/**
 * Guards Pi's `edit` and `write` tools against copying redaction
 * placeholders over the real values that still exist on disk.
 *
 * An emitted placeholder is safe to preserve on a literal line. One example
 * elsewhere in the file is not permission to overwrite an actual secret.
 */

import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";

const PLACEHOLDER = /\[REDACTED:[^\]\s]+\]/g;

export interface WriteCall {
	toolName: string;
	input: Record<string, unknown>;
}

/** Resolve a tool path the way Pi does: `@` prefix stripped, `~` expanded, relative to cwd. */
export function resolveToolPath(cwd: string, filePath: string): string {
	const expanded = filePath.replace(/^@/, "").replace(/^~(?=$|[/\\])/, homedir());
	return resolve(cwd, expanded);
}

function readExisting(path: string): string {
	try {
		// A special file such as a pipe could stall the tool hook indefinitely.
		if (!statSync(path).isFile()) return "";
		return readFileSync(path, "utf-8");
	} catch {
		return ""; // New or unreadable file: nothing on disk legitimizes a placeholder.
	}
}

function usesEmittedPlaceholder(text: string, emitted: ReadonlySet<string>): boolean {
	if (!text.includes("[REDACTED:")) return false;
	for (const [label] of text.matchAll(PLACEHOLDER)) {
		if (emitted.has(label)) return true;
	}
	return false;
}

/**
 * Placeholders the call would introduce that stand in for real values, or an
 * empty array when the call is safe.
 */
export function foreignPlaceholders(
	call: WriteCall,
	emitted: ReadonlySet<string>,
	cwd: string,
	readFile: (path: string) => string = readExisting,
): string[] {
	if (emitted.size === 0 || (call.toolName !== "edit" && call.toolName !== "write")) return [];
	if (typeof call.input.path !== "string") return [];

	const write = call.toolName === "write";
	const edits = !write && Array.isArray(call.input.edits) ? call.input.edits : [call.input];
	const blocked = new Set<string>();
	let existing: string | undefined;
	for (const edit of edits) {
		const old = !write && typeof edit.oldText === "string" ? edit.oldText : "";
		const replacement = write ? edit.content : edit.newText;
		const next = typeof replacement === "string" ? replacement : "";
		if (!usesEmittedPlaceholder(old, emitted) && !usesEmittedPlaceholder(next, emitted)) continue;

		existing ??= readFile(resolveToolPath(cwd, call.input.path)).replaceAll("\r\n", "\n");
		// Only the matched part of an edit can justify its placeholders.
		const source = write ? existing : old.replaceAll("\r\n", "\n");
		if (!write && !existing.includes(source)) {
			for (const [label] of source.matchAll(PLACEHOLDER)) {
				if (emitted.has(label)) blocked.add(label);
			}
		}
		// Consume literal lines once so duplicating one cannot cover a second
		// occurrence. Allow unrelated edits, indentation and newline changes.
		const literals = new Map<string, number>();
		for (const line of source.split("\n")) {
			if (!line.includes("[REDACTED:")) continue;
			const key = line.trim();
			literals.set(key, (literals.get(key) ?? 0) + 1);
		}
		for (const line of next.split("\n")) {
			if (!line.includes("[REDACTED:")) continue;
			const key = line.trim();
			const count = literals.get(key) ?? 0;
			if (count > 0) {
				literals.set(key, count - 1);
				continue;
			}
			for (const [label] of line.matchAll(PLACEHOLDER)) {
				if (emitted.has(label)) blocked.add(label);
			}
		}
	}
	return [...blocked];
}

export function blockReason(toolName: string, path: string, placeholders: string[]): string {
	return (
		`Blocked by secret scanner: this ${toolName} would write ${placeholders.join(", ")} into ${path}. ` +
		"Placeholders stand in for secret values that were removed before you saw them; the file still holds the real values. " +
		"Do not copy placeholders into files. Choose edit oldText/newText that excludes the redacted lines, " +
		"or ask the user to change the secret themselves."
	);
}
