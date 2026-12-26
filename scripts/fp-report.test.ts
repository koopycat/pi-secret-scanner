import { execFileSync } from "node:child_process";
import { symlinkSync } from "node:fs";
import { join } from "node:path";

import { expect, it } from "vitest";

import { githubPat, tempDir } from "../testing/harness.ts";

it("reports skipped inputs without traversing symlink cycles or exposing external files", () => {
	const external = tempDir({ "private.txt": githubPat() });
	const root = tempDir({ "public.txt": "ordinary text", ".env": githubPat(), "binary.dat": "\u0000" });
	symlinkSync(root, join(root, "loop"), "dir");
	symlinkSync(external, join(root, "outside"), "dir");
	symlinkSync(join(external, "private.txt"), join(root, "file.txt"));
	const report = execFileSync(
		process.execPath,
		[join(import.meta.dirname, "fp-report.ts"), join(root, "not-found"), root, "--show-values"],
		{ encoding: "utf-8", timeout: 5000 },
	);

	expect(report).toMatch(/^1 file,/);
	expect(report).toContain("symlinks=3");
	expect(report).toContain("unreadable=1");
	expect(report).toContain("excluded=1");
	expect(report).toContain("binary=1");
	expect(report).not.toContain(githubPat());
});
