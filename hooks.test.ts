import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import { REDACTION_FLASH_MS } from "./feedback.ts";
import { REDACTION_NOTE } from "./hooks.ts";
import { createSecretScanner } from "./index.ts";
import { createState } from "./state.ts";
import { createHarness, githubPat, tempDir } from "./testing/harness.ts";

afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
});

describe("extension factory", () => {
	it("gives each state its own mode and counters", async () => {
		const a = createHarness();
		const b = createHarness();
		await a.run("warn");

		expect(a.state.mode).toBe("warn");
		expect(b.state.mode).toBe("redact");
	});

	it("keeps mode and counters when Pi calls the factory again for a new session", async () => {
		const state = createState();
		const first = createHarness({ state });
		await first.run("confirm");
		await first.provider({ p: "nothing secret here" });

		const second = createHarness({ state });
		expect(second.state.mode).toBe("confirm");
		expect(second.state.stats.scans).toBe(1);
	});

	it("registers the command and every hook it relies on", () => {
		const events: string[] = [];
		createSecretScanner(createState())({
			on: (name: string) => events.push(name),
			registerCommand: vi.fn(),
		} as any);
		expect(events.sort()).toEqual(
			[
				"before_agent_start",
				"before_provider_request",
				"context",
				"session_shutdown",
				"session_start",
				"tool_call",
				"tool_result",
			].sort(),
		);
	});
});

describe("session lifecycle", () => {
	it("clears session decisions and placeholders on a new session, but keeps them on reload", async () => {
		const h = createHarness();
		h.state.sessionWhitelistHashes.add("sha256:x");
		h.state.emittedPlaceholders.add("[REDACTED:X]");

		h.hook("session_start")({ reason: "reload" }, h.ctx);
		expect(h.state.sessionWhitelistHashes.size).toBe(1);
		expect(h.state.emittedPlaceholders.size).toBe(1);

		h.hook("session_start")({ reason: "new" }, h.ctx);
		expect(h.state.sessionWhitelistHashes.size).toBe(0);
		expect(h.state.emittedPlaceholders.size).toBe(0);
	});

	it("clears caches, decisions, and the footer on shutdown", async () => {
		const h = createHarness();
		await h.read(githubPat());
		h.state.sessionWhitelistHashes.add("sha256:x");

		h.hook("session_shutdown")({ reason: "quit" }, h.ctx);

		expect(h.state.textCache.size).toBe(0);
		expect(h.state.sessionWhitelistHashes.size).toBe(0);
		expect(h.state.emittedPlaceholders.size).toBe(0);
		expect(h.state.redactionFlash).toBeNull();
		expect(h.ctx.ui.setStatus).toHaveBeenLastCalledWith("secret-scanner", undefined);
	});
});

describe("modes", () => {
	it("only scans for entropy after opt-in while named rules stay active", async () => {
		const h = createHarness();
		const text = `signing_key=${createHash("sha256").update("fixture").digest("hex")}`;
		const payload = { prompt: text };

		expect(await h.read(text)).toBeUndefined();
		expect(await h.provider(payload)).toBeUndefined();
		expect((await h.read(githubPat())).content[0].text).not.toContain(githubPat());

		await h.run("entropy on");
		expect((await h.read(text)).content[0].text).not.toContain(text);
		expect((await h.provider(payload)).prompt).not.toContain(text);

		await h.run("entropy off");
		expect(await h.read(text)).toBeUndefined();
		expect(await h.provider(payload)).toBeUndefined();
	});

	it("does nothing at all when off", async () => {
		const h = createHarness();
		await h.run("off");

		expect(await h.read(githubPat())).toBeUndefined();
		expect(await h.provider({ p: githubPat() })).toBeUndefined();
		expect(h.hook("context")({ messages: [githubPat()] }, h.ctx)).toBeUndefined();
		expect(h.hook("before_agent_start")({ systemPrompt: "BASE" }, h.ctx)).toBeUndefined();
		expect(h.state.stats.scans).toBe(0);
	});

	it("counts findings in warn mode without changing content", async () => {
		const h = createHarness();
		await h.run("warn");

		expect(await h.read(githubPat())).toBeUndefined();
		expect(await h.provider({ p: githubPat() })).toBeUndefined();
		expect(h.hook("context")({ messages: [githubPat()] }, h.ctx)).toBeUndefined();
		expect(h.state.stats.findingsTotal).toBeGreaterThan(0);
		expect(h.state.stats.redactions).toBe(0);
		expect(h.state.emittedPlaceholders.size).toBe(0);
	});
});

describe("context hook", () => {
	it("sanitizes history in redact mode", () => {
		const h = createHarness();
		const result = h.hook("context")({ messages: [{ role: "user", content: githubPat() }] }, h.ctx);

		expect(result.messages[0].content).toContain("[REDACTED:");
		expect(h.state.stats.redactions).toBe(1);
	});

	it("leaves history to the provider hook in confirm mode", async () => {
		const h = createHarness();
		await h.run("confirm");

		expect(h.hook("context")({ messages: [githubPat()] }, h.ctx)).toBeUndefined();
		expect(h.select).not.toHaveBeenCalled();
	});

	it("does not count the same history twice across turns", () => {
		const h = createHarness();
		const messages = [{ role: "user", content: githubPat() }];
		h.hook("context")({ messages }, h.ctx);
		h.hook("context")({ messages: [...messages, { role: "user", content: "next" }] }, h.ctx);

		expect(h.state.stats.findingsTotal).toBe(1);
		expect(h.state.stats.redactions).toBe(1);
	});
});

describe("tool result scanning", () => {
	it("preserves structured output unless a fresh or cached replacement changes text", async () => {
		const h = createHarness();
		await h.run("entropy on");
		const run = (text: string) =>
			h.hook("tool_result")(
				{
					toolName: "lookup",
					input: {},
					content: [{ type: "text", text }],
					structuredContent: { text },
				},
				h.ctx,
			);
		expect(await run(`digest: ${createHash("sha256").update("artifact").digest("hex")}`)).toBeUndefined();
		expect(h.state.stats.reported).toBe(1);
		for (let i = 0; i < 2; i++) {
			const patch = await run(githubPat());
			expect(patch.content[0].text).toContain("[REDACTED:");
			expect(patch).not.toHaveProperty("structuredContent");
		}
		expect(h.state.stats.redactions).toBe(1);
		await h.run("confirm");
		h.select.mockResolvedValueOnce("Allow once");
		expect(await run(githubPat())).toBeUndefined();
	});
	it("scans results of every tool, not only read and bash", async () => {
		const h = createHarness();
		const result = await h.hook("tool_result")(
			{
				toolName: "grep",
				input: { pattern: "TOKEN" },
				content: [{ type: "text", text: `a.env:1:${githubPat()}` }],
			},
			h.ctx,
		);

		expect(result.content[0].text).toContain("[REDACTED:");
	});

	it("leaves image content untouched", async () => {
		const h = createHarness();
		const image = { type: "image", data: "aGVsbG8=", mimeType: "image/png" };
		const result = await h.hook("tool_result")(
			{ toolName: "read", input: { path: "a.png" }, content: [image, { type: "text", text: githubPat() }] },
			h.ctx,
		);

		expect(result.content[0]).toBe(image);
		expect(result.content[1].text).toContain("[REDACTED:");
	});

	it("skips read results from allowlisted paths but still scans other tools", async () => {
		const cwd = tempDir({ ".secret-scanner.json": JSON.stringify({ whitelist: { paths: ["^fixtures/"] } }) });
		const h = createHarness({ cwd });

		expect(await h.read(githubPat(), "fixtures/token.txt")).toBeUndefined();
		const bash = await h.hook("tool_result")(
			{
				toolName: "bash",
				input: { command: "cat fixtures/token.txt" },
				content: [{ type: "text", text: githubPat() }],
			},
			h.ctx,
		);
		expect(bash.content[0].text).toContain("[REDACTED:");
	});

	it.each(["devenv.lock", "pnpm-lock.yaml", "unrelated.lock"])("keeps credential detection in %s", async (path) => {
		const h = createHarness();
		await h.run("entropy on");
		const digest = `sha256-${createHash("sha256").update("package").digest("base64")}`;
		const text = `integrity: ${digest}\nclient_secret: ${digest}\n${githubPat()}`;
		const result = await h.read(text, path);
		const output = result.content[0].text;
		expect(output).toContain(`integrity: ${digest}\nclient_secret: [REDACTED:HIGH-ENTROPY`);
		expect(output).not.toContain(githubPat());
	});
});

describe("feedback", () => {
	it("counts report-only entropy findings separately from redactable findings", async () => {
		const h = createHarness();
		await h.run("entropy on");
		// A SHA-256 under a generic metadata key is reported, never replaced.
		await h.read(`digest: ${createHash("sha256").update("artifact").digest("hex")}`);

		expect(h.state.stats.reported).toBe(1);
		expect(h.state.stats.findingsTotal).toBe(0);
		expect(h.state.stats.byType).toEqual({});
	});

	it("flashes new redactions in the footer and reverts after the timeout", async () => {
		vi.useFakeTimers();
		const h = createHarness();
		await h.read(githubPat());

		expect(h.lastStatus()).toBe("🔐 REDACTED 1 secret • read result • total:1");
		vi.advanceTimersByTime(REDACTION_FLASH_MS);
		expect(h.lastStatus()).toBe("🔍 secret-scanner: redact • 1 redacted");
	});

	it("logs exact values only in debug mode and only for fresh redactions", async () => {
		const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
		const h = createHarness();
		await h.provider({ p: githubPat() });
		expect(warn).not.toHaveBeenCalled();

		await h.run("debug on");
		await h.provider({ p: githubPat("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890") });
		await h.provider({ p: githubPat("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890") });

		expect(warn).toHaveBeenCalledTimes(1);
		expect(warn.mock.calls[0]?.[0]).toContain(githubPat("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"));
	});
});

describe("confirm mode", () => {
	it("supports per-value redact and allow-once decisions", async () => {
		const h = createHarness();
		await h.run("confirm");

		const providerSecret = githubPat();
		h.select.mockResolvedValueOnce("Redact");
		const providerResult = await h.provider({ prompt: providerSecret });
		expect(h.select.mock.calls[0]?.[0]).toContain(`Value: "${providerSecret}"`);
		expect(providerResult.prompt).toContain("[REDACTED:");

		const readSecret = githubPat("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890");
		h.select.mockResolvedValueOnce("Allow once");
		const readResult = await h.read(readSecret, "fixture.txt");
		expect(readResult).toBeUndefined();

		h.select.mockResolvedValueOnce("Redact");
		await h.hook("tool_result")(
			{ toolName: "bash", input: { command: "print-secret" }, content: [{ type: "text", text: readSecret }] },
			h.ctx,
		);
		expect(h.select).toHaveBeenCalledTimes(3);
		expect(h.confirm).not.toHaveBeenCalled();
	});

	it("shares one allow-once decision across tool-result content items", async () => {
		const h = createHarness();
		await h.run("confirm");
		const secret = githubPat();
		h.select.mockResolvedValueOnce("Allow once");

		const result = await h.hook("tool_result")(
			{
				toolName: "bash",
				input: { command: "print-secret" },
				content: [
					{ type: "text", text: secret },
					{ type: "text", text: `again: ${secret}` },
				],
			},
			h.ctx,
		);

		expect(result).toBeUndefined();
		expect(h.select).toHaveBeenCalledTimes(1);
	});

	it("persists only a fingerprint for project decisions", async () => {
		const cwd = tempDir();
		const h = createHarness({ cwd });
		await h.run("confirm");
		const secret = githubPat();
		h.select.mockResolvedValueOnce("Always allow in this project");

		expect(await h.provider({ prompt: secret })).toBeUndefined();
		const localConfig = readFileSync(join(cwd, ".secret-scanner.local.json"), "utf-8");
		expect(localConfig).toContain("sha256:");
		expect(localConfig).not.toContain(secret);

		const next = createHarness({ cwd });
		await next.run("confirm");
		expect(await next.provider({ prompt: secret })).toBeUndefined();
		expect(next.select).not.toHaveBeenCalled();
	});

	it("keeps the value redacted and explains why when a project decision cannot be saved", async () => {
		const cwd = tempDir({ ".secret-scanner.local.json": `${githubPat()} invalid JSON` });
		const h = createHarness({ cwd });
		await h.run("confirm");
		h.select.mockResolvedValueOnce("Always allow in this project");

		const result = await h.provider({ prompt: githubPat() });

		expect(result.prompt).toContain("[REDACTED:");
		expect(h.lastNotify()?.[0]).toContain("Could not save .secret-scanner.local.json");
		expect(JSON.stringify(h.ctx.ui.notify.mock.calls)).not.toContain(githubPat());
		expect(h.lastNotify()?.[1]).toBe("error");
	});

	it("redacts on cancellation and when no UI is available", async () => {
		const h = createHarness();
		await h.run("confirm");
		const secret = githubPat();

		h.select.mockResolvedValueOnce(undefined);
		const cancelled = await h.provider({ prompt: secret });
		expect(cancelled.prompt).toContain("[REDACTED:");

		const headless = createHarness({ hasUI: false });
		await headless.run("confirm");
		const nonInteractive = await headless.provider({ prompt: githubPat("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890") });
		expect(nonInteractive.prompt).toContain("[REDACTED:");
		expect(headless.select).not.toHaveBeenCalled();
		expect(h.confirm).not.toHaveBeenCalled();
	});

	it("redacts undecided tool and provider values when the dialog fails", async () => {
		const h = createHarness();
		await h.run("confirm");
		const first = githubPat();
		const second = githubPat("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890");
		h.select.mockRejectedValueOnce(new Error("unavailable"));
		const result = await h.read(`${first} ${second}`);
		expect(result.content[0].text).not.toContain(first);
		expect(result.content[0].text).not.toContain(second);
		expect(h.select).toHaveBeenCalledTimes(1);

		h.select.mockResolvedValueOnce("Allow once").mockRejectedValueOnce(new Error("disconnected"));
		const provider = await h.provider({ prompt: first, details: second });
		expect(provider.prompt).toBe(first);
		expect(provider.details).toContain("[REDACTED:");
		expect(provider.details).not.toContain(second);
	});

	it("does not authorize an identical provider field after a one-time tool grant", async () => {
		const h = createHarness();
		await h.run("confirm");
		const secret = githubPat();
		h.select.mockResolvedValueOnce("Allow once").mockResolvedValueOnce("Redact");
		expect(await h.read(secret)).toBeUndefined();
		expect((await h.provider({ messages: [secret] })).messages[0]).toContain("[REDACTED:");
		expect(h.select).toHaveBeenCalledTimes(2);
	});

	it("never caches partially allowed text or sends it headlessly on a later request", async () => {
		const h = createHarness();
		await h.run("confirm");
		const first = githubPat();
		const second = githubPat("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890");
		const payload = { prompt: `${first} ${second}` };
		h.select.mockResolvedValueOnce("Allow once").mockResolvedValueOnce("Redact");
		const result = await h.provider(payload);
		expect(result.prompt).toContain(first);
		expect(result.prompt).not.toContain(second);
		expect(JSON.stringify([...h.state.textCache])).not.toContain(first);
		h.ctx.hasUI = false;
		const headless = await h.provider(payload);
		expect(headless.prompt).not.toContain(first);
		expect(headless.prompt).not.toContain(second);
	});

	it("rechecks entropy-only one-time grants in subsequent provider requests", async () => {
		const h = createHarness();
		await h.run("confirm");
		await h.run("entropy on");
		const payload = { prompt: `signing_key=${createHash("sha256").update("fixture").digest("hex")}` };
		h.select.mockResolvedValueOnce("Allow once").mockResolvedValueOnce("Redact");
		expect(await h.provider(payload)).toBeUndefined();
		expect((await h.provider(payload)).prompt).toContain("signing_key=[REDACTED:HIGH-ENTROPY");
		expect(h.select).toHaveBeenCalledTimes(2);
	});

	it.each(["Allow for this session", "Always allow in this project"])(
		"replaces a cached refusal after %s",
		async (choice) => {
			const h = createHarness();
			await h.run("confirm");
			const secret = githubPat();
			h.select.mockResolvedValueOnce("Redact").mockResolvedValueOnce(choice);
			expect((await h.provider({ prompt: secret })).prompt).toContain("[REDACTED:");
			expect(await h.read(secret)).toBeUndefined();
			expect(await h.provider({ prompt: secret })).toBeUndefined();
			expect(h.select).toHaveBeenCalledTimes(2);
			expect(JSON.stringify([...h.state.textCache])).not.toContain(secret);
		},
	);

	it("keeps a redact decision for re-sent history without asking again", async () => {
		const h = createHarness();
		await h.run("confirm");
		const secret = githubPat();
		h.select.mockResolvedValue("Redact");

		const turn1 = await h.provider({ messages: [secret] });
		const turn2 = await h.provider({ messages: [secret, "more"] });

		expect(turn1.messages[0]).toContain("[REDACTED:");
		expect(turn2.messages[0]).toContain("[REDACTED:");
		expect(h.select).toHaveBeenCalledTimes(1);
	});
});

describe("agent guidance", () => {
	async function redactedRead(text: string, path = ".env") {
		const h = createHarness();
		const result = await h.read(text, path);
		return { ...h, redacted: result.content[0].text as string };
	}

	it("blocks edits and writes that would copy an emitted placeholder over real values", async () => {
		const secret = githubPat();
		const h = await redactedRead(`GITHUB_TOKEN=${secret}\n`);
		writeFileSync(join(h.ctx.cwd, ".env"), `GITHUB_TOKEN=${secret}\n`);
		const placeholder = /\[REDACTED:[^\]]+\]/.exec(h.redacted)![0];

		const edit = h.hook("tool_call")(
			{
				toolName: "edit",
				input: { path: ".env", edits: [{ oldText: h.redacted, newText: `${h.redacted}X=1\n` }] },
			},
			h.ctx,
		);
		const write = h.hook("tool_call")(
			{ toolName: "write", input: { path: "copy.env", content: h.redacted } },
			h.ctx,
		);

		expect(edit.block).toBe(true);
		expect(edit.reason).toContain(placeholder);
		expect(write.block).toBe(true);
	});

	it("allows edits to files that literally contain the placeholder", async () => {
		const h = await redactedRead(`token=${githubPat()}\n`);
		writeFileSync(join(h.ctx.cwd, "notes.md"), `Example output: ${h.redacted}`);

		const edit = h.hook("tool_call")(
			{
				toolName: "edit",
				input: { path: "notes.md", edits: [{ oldText: h.redacted, newText: h.redacted.trim() }] },
			},
			h.ctx,
		);

		expect(edit).toBeUndefined();
	});

	it("does not guard while the scanner is off", async () => {
		const h = await redactedRead(`token=${githubPat()}\n`);
		await h.run("off");

		expect(
			h.hook("tool_call")({ toolName: "write", input: { path: "x", content: h.redacted } }, h.ctx),
		).toBeUndefined();
	});

	it("explains placeholders in the system prompt only while redaction is active", async () => {
		const h = createHarness();
		const active = h.hook("before_agent_start")({ systemPrompt: "BASE" }, h.ctx);
		await h.run("confirm");
		const confirming = h.hook("before_agent_start")({ systemPrompt: "BASE" }, h.ctx);
		await h.run("warn");
		const inactive = h.hook("before_agent_start")({ systemPrompt: "BASE" }, h.ctx);

		expect(active.systemPrompt).toBe(`BASE\n\n${REDACTION_NOTE}`);
		expect(confirming.systemPrompt).toBe(`BASE\n\n${REDACTION_NOTE}`);
		expect(inactive).toBeUndefined();
	});
});
