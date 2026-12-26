import { writeFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it, vi } from "vitest";

import { isPathWhitelisted, loadWhitelist, mergeWhitelists, toJsRegex, whitelistSize } from "./config.ts";
import { createHarness, githubPat, tempDir } from "./testing/harness.ts";

const json = (whitelist: unknown) => JSON.stringify({ whitelist });

describe("toJsRegex", () => {
	it("translates leading gitleaks inline flags", () => {
		expect(toJsRegex("(?i)^abc$").flags).toBe("i");
		expect(toJsRegex("(?ims)x").flags).toBe("ims");
		expect(toJsRegex("(?i)(?m)x").flags).toBe("im");
		expect(toJsRegex("(?i)^ABC$").test("abc")).toBe(true);
	});

	it("leaves plain expressions unchanged", () => {
		expect(toJsRegex("^test_[a-z]+$").source).toBe("^test_[a-z]+$");
		expect(toJsRegex("^test_[a-z]+$").flags).toBe("");
	});
});

describe("loadWhitelist", () => {
	it("returns no whitelist and no errors without configuration", () => {
		expect(loadWhitelist(tempDir())).toEqual({ whitelist: null, errors: [] });
	});

	it("treats configuration without entries as no whitelist", () => {
		const cwd = tempDir({ ".secret-scanner.json": json({}), ".gitleaks.toml": "title = 'x'\n" });
		expect(loadWhitelist(cwd)).toEqual({ whitelist: null, errors: [] });
	});

	it("loads every field of .secret-scanner.json", () => {
		const cwd = tempDir({
			".secret-scanner.json": json({
				values: ["v"],
				value_hashes: ["sha256:ab"],
				value_regexes: ["^x"],
				paths: ["^fixtures/"],
				disable_rules: ["JSON Web Token"],
			}),
		});
		const { whitelist, errors } = loadWhitelist(cwd);

		expect(errors).toEqual([]);
		expect(whitelist?.values).toEqual(new Set(["v"]));
		expect(whitelist?.valueHashes).toEqual(new Set(["sha256:ab"]));
		expect(whitelist?.valueRegexes.map(String)).toEqual(["/^x/"]);
		expect(whitelist?.pathRegexes.map(String)).toEqual(["/^fixtures\\//"]);
		expect(whitelist?.disabledRules).toEqual(new Set(["JSON Web Token"]));
	});

	it("reads both [allowlist] and [[allowlists]] and preserves stopword case", () => {
		const cwd = tempDir({
			".gitleaks.toml": [
				"[allowlist]",
				'stopwords = ["EXAMPLE"]',
				"regexes = ['''(?i)^dummy''']",
				"[[allowlists]]",
				"paths = ['''^test/''']",
				"",
			].join("\n"),
		});
		const { whitelist } = loadWhitelist(cwd);

		expect(whitelist?.values).toEqual(new Set(["EXAMPLE"]));
		expect(whitelist?.valueRegexes[0]?.flags).toBe("i");
		expect(whitelist?.pathRegexes.map(String)).toEqual(["/^test\\//"]);
	});

	it("drops Gitleaks expressions with unsupported flags instead of changing their meaning", () => {
		const cwd = tempDir({
			".gitleaks.toml": '[allowlist]\nregexes = ["(?x)^a b$", "(?i)(?u)^other$", "(?i)^allowed$"]',
		});
		const { whitelist, errors } = loadWhitelist(cwd);
		expect(whitelist?.valueRegexes.map(String)).toEqual(["/^allowed$/i"]);
		expect(errors).toEqual([
			expect.stringContaining("regexes[0]: ignored invalid regex"),
			expect.stringContaining("regexes[1]: ignored invalid regex"),
		]);
	});

	it("merges all three sources", () => {
		const cwd = tempDir({
			".gitleaks.toml": '[allowlist]\nstopwords = ["a"]\n',
			".secret-scanner.json": json({ values: ["b"] }),
			".secret-scanner.local.json": json({ value_hashes: ["sha256:c"] }),
		});
		const { whitelist } = loadWhitelist(cwd);

		expect(whitelist?.values).toEqual(new Set(["a", "b"]));
		expect(whitelist?.valueHashes).toEqual(new Set(["sha256:c"]));
	});

	it("reports unreadable files and keeps the other sources", () => {
		const cwd = tempDir({
			".gitleaks.toml": "[allowlist\n",
			".secret-scanner.json": "{ nope",
			".secret-scanner.local.json": json({ values: ["kept"] }),
		});
		const { whitelist, errors } = loadWhitelist(cwd);

		expect(errors).toHaveLength(2);
		expect(errors[0]).toMatch(/^\.gitleaks\.toml: /);
		expect(errors[1]).toMatch(/^\.secret-scanner\.json: /);
		expect(whitelist?.values).toEqual(new Set(["kept"]));
	});

	it("drops invalid and non-string entries individually", () => {
		const cwd = tempDir({
			".secret-scanner.json": json({ value_regexes: ["(unclosed", 42, "^ok$"], paths: [null], values: ["v", 7] }),
		});
		const { whitelist, errors } = loadWhitelist(cwd);

		expect(whitelist?.valueRegexes.map(String)).toEqual(["/^ok$/"]);
		expect(whitelist?.pathRegexes).toEqual([]);
		expect(whitelist?.values).toEqual(new Set(["v"]));
		expect(errors).toEqual([
			".secret-scanner.json: value_regexes[0]: ignored invalid regex",
			".secret-scanner.json: value_regexes[1]: ignored non-string entry",
			".secret-scanner.json: paths[0]: ignored non-string entry",
		]);
	});

	it("tolerates wrongly typed fields instead of iterating strings", () => {
		const cwd = tempDir({ ".secret-scanner.json": json({ values: "not-an-array", disable_rules: {} }) });
		expect(loadWhitelist(cwd)).toEqual({ whitelist: null, errors: [] });
	});
});

describe("whitelist helpers", () => {
	it("merges nothing to null and one source to itself", () => {
		expect(mergeWhitelists(null, null)).toBeNull();
		const only = loadWhitelist(tempDir({ ".secret-scanner.json": json({ values: ["v"] }) })).whitelist;
		expect(mergeWhitelists(null, only)).toBe(only);
	});

	it("counts every entry kind", () => {
		const cwd = tempDir({
			".gitleaks.toml": '[allowlist]\nstopwords = ["s"]\n',
			".secret-scanner.json": json({
				values: ["v"],
				value_hashes: ["h"],
				value_regexes: ["r"],
				paths: ["p"],
				disable_rules: ["d"],
			}),
		});
		expect(whitelistSize(loadWhitelist(cwd).whitelist!)).toBe(6);
	});

	it("matches paths even with global regexes that keep lastIndex state", () => {
		const whitelist = { ...loadWhitelist(tempDir({ ".secret-scanner.json": json({ values: ["v"] }) })).whitelist! };
		whitelist.pathRegexes = [/^fixtures\//g];

		expect(isPathWhitelisted(whitelist, "fixtures/a")).toBe(true);
		expect(isPathWhitelisted(whitelist, "fixtures/a")).toBe(true);
		expect(isPathWhitelisted(whitelist, "src/a")).toBe(false);
		expect(isPathWhitelisted(null, "fixtures/a")).toBe(false);
	});
});

describe("configuration in the extension", () => {
	it("applies .gitleaks.toml and .secret-scanner.json together", async () => {
		const secret = githubPat();
		const cwd = tempDir({
			".gitleaks.toml": '[allowlist]\nstopwords = ["unrelated"]\n',
			".secret-scanner.json": json({ values: [secret] }),
		});
		expect(await createHarness({ cwd }).provider({ p: secret })).toBeUndefined();
	});

	it("only accepts exact stopwords, not fragments or different casing", async () => {
		const allowed = githubPat();
		const other = githubPat("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890");
		const cwd = tempDir({ ".gitleaks.toml": `[allowlist]\nstopwords = ["ghp_", "KLMNOP", "${allowed}"]\n` });
		const result = await createHarness({ cwd }).provider({ allowed, other });
		expect(result.allowed).toBe(allowed);
		expect(result.other).toContain("[REDACTED:");
	});

	it("does not turn conditional or empty patterns into global exceptions", async () => {
		const cwd = tempDir({
			".gitleaks.toml": '[[allowlists]]\ncondition = "AND"\nregexes = ["^ghp_"]\npaths = ["^test/"]',
			".secret-scanner.json": json({ value_regexes: [".*"], paths: [""] }),
		});
		const h = createHarness({ cwd });
		expect(h.lastNotify()?.[0]).toContain("unsupported allowlist condition");
		expect(h.lastNotify()?.[0]).toContain("matching the empty string");
		expect((await h.read(githubPat(), "src/config")).content[0].text).toContain("[REDACTED:");
	});

	it("shows configuration problems in the UI and still applies valid entries", async () => {
		const secret = githubPat();
		const cwd = tempDir({ ".secret-scanner.json": json({ values: [secret], value_regexes: ["(unclosed"] }) });
		const h = createHarness({ cwd });

		expect(h.ctx.ui.notify).toHaveBeenCalledWith(
			expect.stringContaining("value_regexes[0]: ignored invalid regex"),
			"error",
		);
		expect(await h.provider({ p: secret })).toBeUndefined();
	});

	it("never echoes invalid configuration into notifications or stderr", () => {
		const secret = githubPat();
		const cwd = tempDir({
			".gitleaks.toml": `[allowlist]\nregexes = ["${secret}`,
			".secret-scanner.json": json({ value_regexes: [`(${secret}`, { secret }] }),
			".secret-scanner.local.json": `${secret} invalid JSON`,
		});
		const error = vi.spyOn(console, "error").mockImplementation(() => {});
		try {
			const interactive = createHarness({ cwd });
			createHarness({ cwd, hasUI: false });
			for (const messages of [interactive.ctx.ui.notify.mock.calls, error.mock.calls]) {
				const output = JSON.stringify(messages);
				expect(output).toContain("Secret scanner configuration problems");
				expect(output).toContain("could not read or parse TOML");
				expect(output).toContain("value_regexes[0]: ignored invalid regex");
				expect(output).toContain("value_regexes[1]: ignored non-string entry");
				expect(output).toContain("could not read or parse JSON");
				expect(output).not.toContain(secret);
			}
		} finally {
			error.mockRestore();
		}
	});

	it("picks up edited configuration on /secret-scanner reload", async () => {
		const secret = githubPat();
		const cwd = tempDir();
		const h = createHarness({ cwd });
		expect((await h.provider({ p: secret })).p).toContain("[REDACTED:");

		writeFileSync(join(cwd, ".secret-scanner.json"), json({ values: [secret] }));
		await h.run("reload");

		expect(h.lastNotify()).toEqual(["Secret scanner whitelist reloaded: loaded 1 entries", "info"]);
		expect(await h.provider({ p: secret })).toBeUndefined();
	});
});
