/**
 * Core scanning and redaction logic.
 *
 * Uses a curated set of regex patterns (patterns.ts) for code and payloads.
 *
 * Optionally falls back to Shannon entropy analysis for high-entropy strings.
 */

import { shannonEntropy, findHighEntropyStrings, isCredentialKey } from "./entropy.ts";
import { SECRET_PATTERNS } from "./patterns.ts";

import type { DecodedKind, EntropyAction, EntropyContext, Base64Encoding } from "./entropy.ts";
import type { SecretPattern as _SecretPattern } from "./patterns.ts";

// ── Re-exports ────────────────────────────────────────────────────────────────

export { shannonEntropy };

// ── Types ─────────────────────────────────────────────────────────────────────

export type FindingSource = "regex" | "entropy";

export interface Finding {
	type: string;
	source: FindingSource;
	value: string;
	confidence: "high" | "medium" | "low";
	entropy?: number;
	charSet?: string;
	/** Entropy classification decision. Regex findings always redact. */
	action?: EntropyAction;
	context?: EntropyContext;
	encoding?: Base64Encoding;
	decodedKind?: DecodedKind;
}

export interface ScanResult {
	findings: Finding[];
	/** Findings whose spans were actually replaced after overlap resolution. */
	redactions: Finding[];
	/** Text with secret values replaced by [REDACTED:TYPE] placeholders. */
	redacted: string;
	/** True when the result came from an ephemeral caller-owned scan cache. */
	fromCache?: boolean;
}

export interface ScanCacheEntry {
	redacted: string;
	findings: Finding[];
	redactions: Finding[];
}

export interface ScanOptions {
	/** Enable the optional entropy fallback. Defaults to false. */
	useEntropy?: boolean;
	patterns?: typeof SECRET_PATTERNS;
	/** Exact secret values to skip. */
	whitelist?: Set<string>;
	/** Regex patterns -- if a secret value matches, it's skipped. */
	whitelistRegexes?: RegExp[];
	/** SHA-256 fingerprints of values to skip without retaining their plaintext. */
	whitelistHashes?: Set<string>;
	/** Convert a detected value to the representation used by whitelistHashes. */
	hashWhitelistValue?: (value: string) => string;
	/** Rule names to disable entirely (e.g. "Generic Password Assignment"). */
	disabledRules?: Set<string>;
	/** Skip scanning a string field in a structured payload. */
	skipString?: (key: string, value: string, parent: Record<string, unknown>) => boolean;
	/** Ephemeral cache of sanitized text, owned and invalidated by the extension. */
	textCache?: Map<string, ScanCacheEntry>;
	/** When false, bypass cache reads and scan fresh (the result still refreshes the entry). */
	cacheRead?: boolean;
	/**
	 * When false, keep the scan result out of the cache. "clean" caches only
	 * results without redactions (used while a user may still decline one).
	 */
	cacheWrite?: boolean | "clean";
	/** Hashes text before using it as a cache key, avoiding raw transcript keys. */
	textCacheKey?: (text: string) => string;
	/** Maximum number of entries retained in the text cache. */
	textCacheMaxEntries?: number;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/** The placeholder that replaces a finding of the given type. */
export function placeholderFor(type: string): string {
	return `[REDACTED:${type.toUpperCase().replace(/\s+/g, "_")}]`;
}

function isWhitelisted(value: string, options?: ScanOptions): boolean {
	if (!options) return false;
	if (options.whitelist?.has(value)) return true;
	if (options.whitelistHashes?.size && options.hashWhitelistValue) {
		if (options.whitelistHashes.has(options.hashWhitelistValue(value))) return true;
	}
	for (const re of options.whitelistRegexes ?? []) {
		re.lastIndex = 0;
		if (re.test(value)) return true;
	}
	return false;
}

// ── Text scanning ─────────────────────────────────────────────────────────────

type ExecWithIndices = RegExpExecArray & { indices?: Array<[number, number] | undefined> };

export function scanText(text: string, options?: ScanOptions, credentialField = false): ScanResult {
	// A scalar under a credential key must never reuse a benign text result.
	const cache = credentialField ? undefined : options?.textCache;
	const textKey = cache ? (options?.textCacheKey?.(text) ?? text) : text;
	const cached = options?.cacheRead === false ? undefined : cache?.get(textKey);
	if (cached) {
		// Refresh insertion order for the bounded LRU-like cache.
		cache?.delete(textKey);
		cache?.set(textKey, cached);
		// Copy on hit: callers must never hold references to cache-owned state,
		// or a stray mutation would silently corrupt every future cache read.
		return {
			findings: cached.findings.map((finding) => ({ ...finding })),
			redactions: cached.redactions.map((finding) => ({ ...finding })),
			redacted: cached.redacted,
			fromCache: true,
		};
	}

	const patterns = options?.patterns ?? SECRET_PATTERNS;
	const disabled = options?.disabledRules;
	const findings: Finding[] = [];
	let containsAllowedValue = false;

	type Redaction = { start: number; end: number; placeholder: string; finding: Finding };
	const candidates: Redaction[] = [];

	// Phase 1: Regex patterns.
	for (const pattern of patterns) {
		if (disabled?.has(pattern.name)) continue;

		// Clone with the `d` flag when the pattern targets a capture group so the
		// group's offset is exact even if the value recurs inside the assignment
		// prefix (e.g. `token=token12345678`).
		const regex =
			pattern.secretGroup === undefined
				? pattern.regex
				: new RegExp(pattern.regex.source, `${pattern.regex.flags}d`);

		regex.lastIndex = 0;
		let match: RegExpExecArray | null;
		while ((match = regex.exec(text)) !== null) {
			const group = pattern.secretGroup;
			const value = group === undefined ? match[0] : match[group];
			if (!value) {
				if (match[0].length === 0) regex.lastIndex++;
				continue;
			}
			if (pattern.rejectValue?.(value, match)) continue;

			let start: number;
			if (group === undefined) {
				start = match.index;
			} else {
				const indices = (match as ExecWithIndices).indices?.[group];
				if (!indices) continue;
				start = indices[0];
			}
			const end = start + value.length;

			if (value.startsWith("[REDACTED:")) continue;
			if (isWhitelisted(value, options)) {
				containsAllowedValue = true;
				continue;
			}

			const finding: Finding = {
				type: pattern.name,
				source: "regex",
				value,
				confidence: pattern.confidence,
			};
			findings.push(finding);
			candidates.push({ start, end, placeholder: placeholderFor(pattern.name), finding });
		}
	}

	// Phase 2: Entropy detection (opt-in).
	if (options?.useEntropy === true) {
		for (const ef of findHighEntropyStrings(text, credentialField)) {
			if (isWhitelisted(ef.value, options)) {
				containsAllowedValue = true;
				continue;
			}
			if (candidates.some((part) => ef.start < part.end && part.start < ef.end)) continue;

			const finding: Finding = {
				type: `High-Entropy ${ef.charSet.toUpperCase()}`,
				source: "entropy",
				value: ef.value,
				confidence: "low",
				entropy: ef.entropy,
				charSet: ef.charSet,
				action: ef.action,
				context: ef.context,
				encoding: ef.encoding,
				decodedKind: ef.decodedKind,
			};
			findings.push(finding);
			if (ef.action === "redact") {
				candidates.push({ start: ef.start, end: ef.end, placeholder: placeholderFor(finding.type), finding });
			}
		}
	}

	// Prefer provider rules over generic matches. On equal confidence cover
	// the entire credential, e.g. a URL containing a PAT and a password.
	const confidenceRank = { high: 0, medium: 1, low: 2 } as const;
	candidates.sort(
		(a, b) =>
			confidenceRank[a.finding.confidence] - confidenceRank[b.finding.confidence] ||
			b.end - b.start - (a.end - a.start) ||
			a.start - b.start,
	);
	const selected: Redaction[] = [];
	for (const candidate of candidates) {
		if (selected.some((part) => candidate.start < part.end && part.start < candidate.end)) continue;
		selected.push(candidate);
	}
	selected.sort((a, b) => a.start - b.start);

	let cursor = 0;
	let redacted = "";
	for (const part of selected) {
		redacted += text.slice(cursor, part.start) + part.placeholder;
		cursor = part.end;
	}
	redacted += text.slice(cursor);

	const result: ScanResult = { findings, redactions: selected.map((part) => part.finding), redacted };
	const writable = options?.cacheWrite === "clean" ? result.redactions.length === 0 : options?.cacheWrite !== false;
	// The output can still contain allowed plaintext even when other values
	// were redacted. Reusing it would turn an operation into a session grant.
	if (cache && writable && !containsAllowedValue) {
		// Do not retain the original secret values in the cache. Cached findings
		// still carry their type and context for accounting/UI, while a cache miss
		// is the only place where the exact value is available for optional debug
		// logging.
		const cachedFindings = result.findings.map((finding) => ({ ...finding, value: "" }));
		const cachedRedactions = result.redactions.map((finding) => ({ ...finding, value: "" }));
		cache.set(textKey, {
			findings: cachedFindings,
			redactions: cachedRedactions,
			redacted: result.redacted,
		});
		const limit = options?.textCacheMaxEntries ?? Number.POSITIVE_INFINITY;
		while (cache.size > limit) {
			const oldest = cache.keys().next().value;
			if (oldest === undefined) break;
			cache.delete(oldest);
		}
	}
	return result;
}

// ── Object scanning (for provider payloads) ───────────────────────────────────

/**
 * Object keys whose string values are file-system paths, never secrets.
 * Edit-tool payloads carry project paths here; scanning them corrupted the
 * path in-flight (the LLM received `[REDACTED:HIGH-ENTROPY_MIXED].ts` and the
 * edit failed with ENOENT). Credential-bearing keys (token, secret, …) are
 * deliberately NOT in this list -- their values always stay scannable.
 */
const PATH_KEYS = new Set([
	"path",
	"file_path",
	"filepath",
	"abs_path",
	"absolute_path",
	"cwd",
	"dir",
	"directory",
	"folder",
	"workdir",
	"working_dir",
]);

function normalizeKey(key: string): string {
	return key
		.replace(/([a-z0-9])([A-Z])/g, "$1_$2")
		.replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
		.toLowerCase();
}

// Pi converts its typed blocks to different wire formats before the final
// scan. Only follow the provider's replay locations, never tool arguments.
type ReplayScope = "messages" | "contents" | "input" | "assistant" | "model" | "reasoningContent" | "reasoningText";

function replayScope(
	parent: Record<string, unknown>,
	key: string,
	scope: ReplayScope | undefined,
	root: unknown,
): ReplayScope | undefined {
	if (
		parent === root &&
		(key === "messages" || key === "contents" || key === "input") &&
		Array.isArray(parent[key])
	) {
		return key;
	}
	if (scope === "messages" && parent.role === "assistant" && key === "content") return "assistant";
	if (scope === "contents" && parent.role === "model" && key === "parts") return "model";
	if (scope === "assistant" && key === "reasoningContent") return "reasoningContent";
	if (scope === "reasoningContent" && key === "reasoningText") return "reasoningText";
	return undefined;
}

function isOpaqueProviderField(normalized: string, parent: Record<string, unknown>, scope?: ReplayScope): boolean {
	const type = parent.type;

	// Provider-native signatures and image bytes are opaque replay data, not
	// prompt text. Restrict this to their typed content shapes so a user field
	// merely named `thinkingSignature` cannot bypass scanning.
	if (normalized === "thinking_signature") return type === "thinking";
	if (normalized === "text_signature") return type === "text";
	if (normalized === "thought_signature") return type === "toolCall" || scope === "model";
	if (normalized === "signature") {
		return (
			(scope === "assistant" && type === "thinking") ||
			(scope === "input" && type === "thought") ||
			scope === "reasoningText"
		);
	}
	if (normalized === "data") {
		return (
			(type === "image" && typeof parent.mimeType === "string") ||
			(scope === "assistant" && type === "redacted_thinking")
		);
	}
	return false;
}

export interface ObjectScanResult {
	findings: Finding[];
	/** Findings whose values were actually replaced. */
	redactions: Finding[];
	/** Findings discovered during this scan, excluding cache hits. */
	freshFindings: Finding[];
	/** Redactions discovered during this scan, excluding cache hits. */
	freshRedactions: Finding[];
	/** Deep clone of the object with secret string values replaced. */
	redactedObject: unknown;
	/** True if any findings were made, including cached findings. */
	hasFindings: boolean;
}

/**
 * Recursively walks a JSON-serializable object, scanning every string value.
 * Returns a deep clone where secrets are replaced with placeholders.
 */
export function scanObject(obj: unknown, options?: ScanOptions): ObjectScanResult {
	const allFindings: Finding[] = [];
	const allRedactions: Finding[] = [];
	const freshFindings: Finding[] = [];
	const freshRedactions: Finding[] = [];

	function walk(node: unknown, credentialField = false, scope?: ReplayScope): unknown {
		if (typeof node === "string") {
			const result = scanText(node, options, credentialField);
			allFindings.push(...result.findings);
			allRedactions.push(...result.redactions);
			if (!result.fromCache) {
				freshFindings.push(...result.findings);
				freshRedactions.push(...result.redactions);
			}
			return result.redacted;
		}

		if (Array.isArray(node)) {
			return node.map((item) => walk(item, credentialField, scope));
		}

		if (node !== null && typeof node === "object") {
			// Bedrock sends raw bytes for images and encrypted reasoning. Walking
			// them as objects would turn each byte into a numbered property.
			if (ArrayBuffer.isView(node)) return node;
			const parent = node as Record<string, unknown>;
			const out: Record<string, unknown> = {};
			for (const [key, value] of Object.entries(parent)) {
				if (typeof value === "string") {
					const normalized = normalizeKey(key);
					if (
						PATH_KEYS.has(normalized) ||
						isOpaqueProviderField(normalized, parent, scope) ||
						options?.skipString?.(key, value, parent)
					) {
						out[key] = value;
						continue;
					}
					out[key] = walk(value, isCredentialKey(key));
				} else if (value !== null && typeof value === "object") {
					out[key] = walk(
						value,
						Array.isArray(value) && isCredentialKey(key),
						replayScope(parent, key, scope, obj),
					);
				} else {
					out[key] = value;
				}
			}
			return out;
		}

		return node;
	}

	const redactedObject = walk(obj);

	return {
		findings: allFindings,
		redactions: allRedactions,
		freshFindings,
		freshRedactions,
		redactedObject,
		hasFindings: allFindings.length > 0,
	};
}

// ── Summary helpers ───────────────────────────────────────────────────────────

export function formatFindings(findings: Finding[]): string {
	if (findings.length === 0) return "No secrets detected.";

	const seen = new Set<string>();
	const lines: string[] = [];

	for (const f of findings) {
		if (seen.has(f.type)) continue;
		seen.add(f.type);

		const confidence = f.confidence === "high" ? "🔴" : f.confidence === "medium" ? "🟡" : "🟢";
		let line = `  ${confidence} ${f.type}`;
		if (f.entropy) {
			line += ` (entropy: ${f.entropy.toFixed(1)}, charset: ${f.charSet})`;
		}
		lines.push(line);
	}

	return lines.join("\n");
}

/**
 * Format findings for an explicit confirmation dialog. Unlike the ordinary
 * summary, this intentionally includes complete values so the user can make
 * an informed decision. Values are escaped onto one line to prevent terminal
 * control characters from changing the dialog rendering.
 */
export function formatConfirmFindings(findings: Finding[]): string {
	if (findings.length === 0) return "No secrets detected.";

	const grouped = new Map<string, Map<string, { finding: Finding; count: number }>>();
	for (const finding of findings) {
		let values = grouped.get(finding.type);
		if (!values) {
			values = new Map();
			grouped.set(finding.type, values);
		}

		const existing = values.get(finding.value);
		if (existing) existing.count++;
		else values.set(finding.value, { finding, count: 1 });
	}

	const lines: string[] = [];
	for (const values of grouped.values()) {
		for (const { finding, count } of values.values()) {
			const confidence = finding.confidence === "high" ? "🔴" : finding.confidence === "medium" ? "🟡" : "🟢";
			let heading = `${confidence} ${finding.type}`;
			if (finding.entropy) {
				heading += ` (entropy: ${finding.entropy.toFixed(1)}, charset: ${finding.charSet})`;
			}
			if (count > 1) heading += ` — ${count} occurrences`;

			lines.push(heading, `  Value: ${escapeConfirmationValue(finding.value)}`);
		}
	}

	return lines.join("\n");
}

function escapeConfirmationValue(value: string): string {
	const json = JSON.stringify(value);
	return json.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, (character) => {
		const codePoint = character.codePointAt(0) ?? 0;
		return codePoint <= 0xffff ? `\\u${codePoint.toString(16).padStart(4, "0")}` : `\\u{${codePoint.toString(16)}}`;
	});
}

export function countByType(findings: Finding[]): Record<string, number> {
	const counts: Record<string, number> = {};
	for (const f of findings) {
		counts[f.type] = (counts[f.type] ?? 0) + 1;
	}
	return counts;
}
