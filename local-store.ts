/**
 * Persists "Always allow in this project" decisions as SHA-256 fingerprints
 * in `.secret-scanner.local.json`. Plaintext values are never written.
 *
 * The file is owner-only (0600), excluded through the repository-local
 * `.git/info/exclude`, and updated under a lock file with an atomic rename
 * so concurrent Pi processes in one project cannot lose each other's entries.
 */

import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
	appendFileSync,
	chmodSync,
	closeSync,
	existsSync,
	openSync,
	readFileSync,
	renameSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

import { LOCAL_CONFIG_NAME } from "./config.ts";

import type { WhitelistConfig } from "./config.ts";

export interface LockOptions {
	attempts: number;
	retryMs: number;
}

export const DEFAULT_LOCK_OPTIONS: LockOptions = { attempts: 40, retryMs: 25 };

/** Only fixed, scanner-authored diagnostics may reach the confirmation UI. */
export class LocalConfigError extends Error {}

function gitOutput(cwd: string, args: string[]): string {
	// Strip Git's line ending, not leading/trailing spaces in a path.
	return execFileSync("git", args, { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"] }).replace(
		/\r?\n$/,
		"",
	);
}

/** Keep the local file out of Git without editing the shared `.gitignore`. */
function excludeFromGit(cwd: string): void {
	let root: string;
	try {
		root = gitOutput(cwd, ["rev-parse", "--show-toplevel"]);
	} catch {
		return; // Non-Git project.
	}

	// Ask Git for the path of cwd inside the work tree: comparing cwd with
	// --show-toplevel breaks when either side goes through a symlink (macOS
	// /var -> /private/var, symlinked project directories).
	const relativeConfigPath = `${gitOutput(cwd, ["rev-parse", "--show-prefix"])}${LOCAL_CONFIG_NAME}`;
	if (/[\r\n]/.test(relativeConfigPath)) {
		throw new LocalConfigError("Git exclude patterns cannot contain line breaks");
	}
	if (gitOutput(cwd, ["ls-files", "--", LOCAL_CONFIG_NAME])) {
		throw new LocalConfigError(
			`${LOCAL_CONFIG_NAME} is already tracked by Git; untrack it before saving local decisions`,
		);
	}

	const excludePath = gitOutput(root, ["rev-parse", "--git-path", "info/exclude"]);
	if (!excludePath) throw new Error("Git did not return an info/exclude path");
	const absoluteExcludePath = resolve(root, excludePath);
	// The prefix is a literal directory name, not a Git wildcard pattern.
	const pattern = `/${relativeConfigPath.replace(/[\\*?[\]]/g, "\\$&")}`;
	const existing = existsSync(absoluteExcludePath) ? readFileSync(absoluteExcludePath, "utf-8") : "";
	if (!existing.split(/\r?\n/).includes(pattern)) {
		const separator = existing.length > 0 && !existing.endsWith("\n") ? "\n" : "";
		appendFileSync(absoluteExcludePath, `${separator}${pattern}\n`);
	}
	// A project .gitignore can override info/exclude with a negated pattern.
	try {
		gitOutput(cwd, ["check-ignore", "--quiet", "--", LOCAL_CONFIG_NAME]);
	} catch {
		throw new LocalConfigError(`Git did not ignore ${LOCAL_CONFIG_NAME}; check .gitignore overrides`);
	}
}

// Age cannot establish that the owner exited. Never unlink another writer's
// lock, even if a slow Git command or a suspended Pi process has held it for minutes.
async function acquireLock(lockPath: string, options: LockOptions): Promise<number> {
	for (let attempt = 0; attempt < options.attempts; attempt++) {
		try {
			return openSync(lockPath, "wx", 0o600);
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
			if (attempt + 1 < options.attempts) await sleep(options.retryMs);
		}
	}
	throw new LocalConfigError(
		`${LOCAL_CONFIG_NAME} is locked; remove ${LOCAL_CONFIG_NAME}.lock only after confirming no process is saving decisions`,
	);
}

function parseLocalConfig(contents: string): { whitelist?: WhitelistConfig } {
	let parsed: unknown;
	try {
		parsed = JSON.parse(contents);
	} catch {
		throw new LocalConfigError(`${LOCAL_CONFIG_NAME} contains invalid JSON`);
	}
	// Arrays silently discard non-index properties on save. Validate the
	// fields we modify before replacing anything on disk.
	if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
		throw new LocalConfigError(`${LOCAL_CONFIG_NAME} must contain a JSON object`);
	}
	if ("whitelist" in parsed) {
		const wl = parsed.whitelist;
		if (!wl || typeof wl !== "object" || Array.isArray(wl)) {
			throw new LocalConfigError(`${LOCAL_CONFIG_NAME} must contain a whitelist object`);
		}
		if (
			"value_hashes" in wl &&
			(!Array.isArray(wl.value_hashes) || wl.value_hashes.some((hash: unknown) => typeof hash !== "string"))
		) {
			throw new LocalConfigError(`${LOCAL_CONFIG_NAME} value_hashes must be a list of strings`);
		}
	}
	return parsed;
}

/** Add one fingerprint to the project's local allowlist, preserving other fields. */
export async function persistProjectFingerprint(
	cwd: string,
	fingerprint: string,
	lockOptions: LockOptions = DEFAULT_LOCK_OPTIONS,
): Promise<void> {
	const configPath = join(cwd, LOCAL_CONFIG_NAME);
	const lockPath = `${configPath}.lock`;
	const lockFd = await acquireLock(lockPath, lockOptions);

	const temporaryPath = `${configPath}.tmp-${randomUUID()}`;
	try {
		excludeFromGit(cwd);
		const parsed = existsSync(configPath) ? parseLocalConfig(readFileSync(configPath, "utf-8")) : {};
		const hashes = new Set(parsed.whitelist?.value_hashes ?? []);
		hashes.add(fingerprint);
		parsed.whitelist = { ...parsed.whitelist, value_hashes: [...hashes].sort() };

		writeFileSync(temporaryPath, `${JSON.stringify(parsed, null, "\t")}\n`, { mode: 0o600, flag: "wx" });
		renameSync(temporaryPath, configPath);
		chmodSync(configPath, 0o600);
	} finally {
		rmSync(temporaryPath, { force: true });
		closeSync(lockFd);
		// Never let lock cleanup mask the original error.
		rmSync(lockPath, { force: true });
	}
}
