import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it, vi } from "vitest";

import secretScanner from "./index.ts";
import { createHarness, githubPat, mountExtension, tempDir } from "./testing/harness.ts";

describe("extension integration", () => {
	it("retains session decisions and the write guard across a real module reload, not a new session", async () => {
		const first = mountExtension(secretScanner);
		const secret = githubPat();
		const { prompt } = await first.provider({ prompt: secret });
		const write = { toolName: "write", input: { path: "copy.env", content: prompt } };
		await first.run("confirm");
		first.select.mockResolvedValueOnce("Allow for this session");
		expect(await first.provider({ prompt: secret })).toBeUndefined();
		expect(first.select).toHaveBeenCalledTimes(1);
		first.hook("session_shutdown")({ reason: "reload" }, first.ctx);

		// A static import would reuse the old module and miss reload regressions.
		vi.resetModules();
		const reloaded = await import("./index.ts");
		const next = mountExtension(reloaded.default, { cwd: first.ctx.cwd }, "reload");
		await next.run("confirm");
		expect(await next.provider({ prompt: secret })).toBeUndefined();
		expect(next.select).not.toHaveBeenCalled();
		expect(next.hook("tool_call")(write, next.ctx).block).toBe(true);

		next.hook("session_shutdown")({ reason: "new" }, next.ctx);
		next.hook("session_start")({ reason: "new" }, next.ctx);
		expect(next.hook("tool_call")(write, next.ctx)).toBeUndefined();
		expect((await next.provider({ prompt: secret })).prompt).toContain("[REDACTED:");
		expect(next.select).toHaveBeenCalledTimes(1);
	});

	it.each([false, true])("persists Git-ignored project fingerprints (linked worktree: %s)", async (linked) => {
		const directory = realpathSync(tempDir());
		const root = join(directory, "repository");
		mkdirSync(root);
		const git = (cwd: string, ...args: string[]) =>
			execFileSync("git", args, { cwd, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }).trim();
		git(root, "init", "--quiet");
		git(
			root,
			"-c",
			"user.name=Test",
			"-c",
			"user.email=test@example.invalid",
			"commit",
			"--allow-empty",
			"--quiet",
			"-m",
			"Test",
		);
		const cwd = linked ? join(directory, "worktree") : root;
		if (linked) git(root, "worktree", "add", "--detach", cwd);
		const h = createHarness({ cwd });
		await h.run("confirm");
		const secret = githubPat();
		h.select.mockResolvedValueOnce("Always allow in this project");

		expect(await h.provider({ prompt: secret })).toBeUndefined();
		const localPath = join(cwd, ".secret-scanner.local.json");
		const localConfig = readFileSync(localPath, "utf-8");
		expect(JSON.parse(localConfig).whitelist.value_hashes).toEqual([
			`sha256:${createHash("sha256").update(secret).digest("hex")}`,
		]);
		expect(localConfig).not.toContain(secret);
		expect(statSync(localPath).mode & 0o777).toBe(0o600);
		expect(git(cwd, "check-ignore", ".secret-scanner.local.json")).toBe(".secret-scanner.local.json");

		const next = createHarness({ cwd });
		await next.run("confirm");
		expect(await next.provider({ prompt: secret })).toBeUndefined();
		expect(next.select).not.toHaveBeenCalled();
	});
});
