import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { LocalConfigError, persistProjectFingerprint } from "./local-store.ts";
import { tempDir } from "./testing/harness.ts";

const LOCAL = ".secret-scanner.local.json";
const FAST_LOCK = { attempts: 3, retryMs: 1 };

function gitRepo(): string {
	const root = tempDir();
	execFileSync("git", ["init", "-q"], { cwd: root });
	return root;
}

function readLocal(cwd: string): { whitelist: { value_hashes: string[]; values?: string[] } } {
	return JSON.parse(readFileSync(join(cwd, LOCAL), "utf-8"));
}

function exclude(root: string): string {
	return readFileSync(join(root, ".git", "info", "exclude"), "utf-8");
}

describe("persistProjectFingerprint", () => {
	it("creates an owner-only file with sorted, de-duplicated fingerprints", async () => {
		const cwd = tempDir();
		await persistProjectFingerprint(cwd, "sha256:bb");
		await persistProjectFingerprint(cwd, "sha256:aa");
		await persistProjectFingerprint(cwd, "sha256:bb");

		expect(readLocal(cwd).whitelist.value_hashes).toEqual(["sha256:aa", "sha256:bb"]);
		expect(statSync(join(cwd, LOCAL)).mode & 0o777).toBe(0o600);
	});

	it("preserves other fields in an existing local file", async () => {
		const cwd = tempDir({ [LOCAL]: JSON.stringify({ note: "kept", whitelist: { values: ["v"] } }) });
		await persistProjectFingerprint(cwd, "sha256:aa");

		const saved = JSON.parse(readFileSync(join(cwd, LOCAL), "utf-8"));
		expect(saved).toEqual({ note: "kept", whitelist: { values: ["v"], value_hashes: ["sha256:aa"] } });
	});

	it("leaves no lock or temporary files behind", async () => {
		const cwd = tempDir();
		await persistProjectFingerprint(cwd, "sha256:aa");
		expect(readdirSync(cwd)).toEqual([LOCAL]);
	});

	it.each([
		"{ broken",
		"null",
		"[]",
		'{"whitelist":[]}',
		'{"whitelist":{"value_hashes":"not a list"}}',
		'{"whitelist":{"value_hashes":[42]}}',
	])("does not overwrite invalid local configuration: %s", async (contents) => {
		const cwd = tempDir({ [LOCAL]: contents });
		await expect(persistProjectFingerprint(cwd, "sha256:aa")).rejects.toThrow(LocalConfigError);
		expect(readdirSync(cwd)).toEqual([LOCAL]);
		expect(readFileSync(join(cwd, LOCAL), "utf-8")).toBe(contents);
	});
});

describe("locking", () => {
	it.each([0, 60_000])("leaves another writer's lock intact even when it is %i ms old", async (ageMs) => {
		const cwd = tempDir({ [`${LOCAL}.lock`]: "owner" });
		const lock = join(cwd, `${LOCAL}.lock`);
		const acquired = new Date(Date.now() - ageMs);
		utimesSync(lock, acquired, acquired);

		await expect(persistProjectFingerprint(cwd, "sha256:aa", FAST_LOCK)).rejects.toThrow(
			/locked; remove .*\.lock only after confirming no process is saving decisions/,
		);
		expect(readFileSync(lock, "utf-8")).toBe("owner");
		expect(existsSync(join(cwd, LOCAL))).toBe(false);
	});

	it("serializes concurrent writers without losing entries", async () => {
		const cwd = tempDir();
		const hashes = Array.from({ length: 8 }, (_, i) => `sha256:${i}`);
		await Promise.all(hashes.map((hash) => persistProjectFingerprint(cwd, hash)));

		expect(readLocal(cwd).whitelist.value_hashes).toEqual(hashes);
	});
});

describe("git exclusion", () => {
	// Temporary directories on macOS live under the /var -> /private/var
	// symlink, so these tests also cover symlinked project paths.
	it("adds the local file to .git/info/exclude exactly once", async () => {
		const root = gitRepo();
		await persistProjectFingerprint(root, "sha256:aa");
		await persistProjectFingerprint(root, "sha256:bb");

		expect(
			exclude(root)
				.split("\n")
				.filter((line) => line === `/${LOCAL}`),
		).toHaveLength(1);
		expect(execFileSync("git", ["status", "--porcelain"], { cwd: root, encoding: "utf-8" })).toBe("");
	});

	it("excludes the file relative to the repository root when Pi runs in a subdirectory", async () => {
		const root = gitRepo();
		const sub = join(root, "packages", "app");
		mkdirSync(sub, { recursive: true });
		await persistProjectFingerprint(sub, "sha256:aa");

		expect(exclude(root).split("\n")).toContain(`/packages/app/${LOCAL}`);
	});

	it("ignores only the exact subdirectory, including spaces and pattern characters", async () => {
		const root = gitRepo();
		const sub = join(root, " app[1]");
		mkdirSync(sub);
		await persistProjectFingerprint(sub, "sha256:aa");
		expect(execFileSync("git", ["status", "--porcelain"], { cwd: root, encoding: "utf-8" })).toBe("");
		const sibling = join(root, " app1");
		mkdirSync(sibling);
		writeFileSync(join(sibling, LOCAL), "{}");
		expect(
			execFileSync("git", ["status", "--porcelain", "--untracked-files=all"], { cwd: root, encoding: "utf-8" }),
		).toContain(`app1/${LOCAL}`);
	});

	it("rejects line breaks that cannot be represented in a Git exclude entry", async () => {
		const root = gitRepo();
		const sub = join(root, "broken\npattern");
		mkdirSync(sub);
		const before = exclude(root);
		await expect(persistProjectFingerprint(sub, "sha256:aa")).rejects.toThrow(/line breaks/);
		expect(exclude(root)).toBe(before);
		expect(existsSync(join(sub, LOCAL))).toBe(false);
	});

	it("refuses to persist when a project rule overrides the local exclusion", async () => {
		const root = gitRepo();
		writeFileSync(join(root, ".gitignore"), `!${LOCAL}\n`);
		await expect(persistProjectFingerprint(root, "sha256:aa")).rejects.toThrow(/Git did not ignore/);
		expect(existsSync(join(root, LOCAL))).toBe(false);
	});

	it("appends on a new line when the exclude file lacks a trailing newline", async () => {
		const root = gitRepo();
		writeFileSync(join(root, ".git", "info", "exclude"), "*.log");
		await persistProjectFingerprint(root, "sha256:aa");

		expect(exclude(root)).toBe(`*.log\n/${LOCAL}\n`);
	});

	it("refuses to write a local file that is tracked by Git", async () => {
		const root = gitRepo();
		writeFileSync(join(root, LOCAL), JSON.stringify({ whitelist: {} }));
		execFileSync("git", ["add", LOCAL], { cwd: root });

		await expect(persistProjectFingerprint(root, "sha256:aa")).rejects.toThrow(/already tracked by Git/);
		expect(readLocal(root).whitelist).toEqual({});
		expect(existsSync(join(root, `${LOCAL}.lock`))).toBe(false);
	});
});
