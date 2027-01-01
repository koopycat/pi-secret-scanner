/**
 * False-positive report: scan files or directories the way the extension
 * scans `read` results and summarize what would be replaced or reported.
 *
 * Point it at code that should contain no secrets (a checkout, a lockfile
 * directory, saved command output) and every "replace" line is a false
 * positive worth a fixture in fixtures/benign/.
 *
 *   pnpm fp-report <path>... [--entropy] [--show-values]
 *
 * Values are hidden by default because real directories can contain real
 * secrets; --show-values prints them truncated. Requires Node >= 22.18.
 */

import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";

import { scanText } from "../scanner.ts";

import type { Dirent, Stats } from "node:fs";

const SKIPPED_DIRECTORIES = new Set([".git", "node_modules", ".venv", "target", "dist", ".direnv"]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const SAMPLES_PER_GROUP = 5;

const args = process.argv.slice(2);
const showValues = args.includes("--show-values");
const useEntropy = args.includes("--entropy");
const roots = args.filter((arg) => arg !== "--show-values" && arg !== "--entropy");
if (roots.length === 0) {
	console.error("usage: pnpm fp-report <path>... [--entropy] [--show-values]");
	process.exit(2);
}

const skipped = { symlinks: 0, unreadable: 0, excluded: 0, oversized: 0, binary: 0, special: 0 };

function* walk(path: string): Generator<string> {
	let stat: Stats;
	try {
		stat = lstatSync(path);
	} catch {
		skipped.unreadable++;
		return;
	}
	if (stat.isSymbolicLink()) {
		skipped.symlinks++;
		return;
	}
	if (stat.isFile()) {
		if (stat.size > MAX_FILE_BYTES) skipped.oversized++;
		else yield path;
		return;
	}
	if (!stat.isDirectory()) {
		skipped.special++;
		return;
	}
	let entries: Dirent[];
	try {
		entries = readdirSync(path, { withFileTypes: true });
	} catch {
		skipped.unreadable++;
		return;
	}
	for (const entry of entries) {
		if (entry.name.startsWith(".env") || (entry.isDirectory() && SKIPPED_DIRECTORIES.has(entry.name))) {
			skipped.excluded++;
			continue;
		}
		yield* walk(join(path, entry.name));
	}
}

interface Group {
	count: number;
	samples: string[];
}

const groups = new Map<string, Group>();
let files = 0;
let bytes = 0;
const started = performance.now();

for (const root of roots) {
	for (const file of walk(resolve(root))) {
		let data: Buffer;
		try {
			data = readFileSync(file);
		} catch {
			skipped.unreadable++;
			continue;
		}
		if (data.includes(0)) {
			skipped.binary++;
			continue;
		}
		files++;
		bytes += data.length;

		const result = scanText(data.toString("utf-8"), { useEntropy });
		const replaced = new Set(result.redactions);
		for (const finding of result.findings) {
			const action = replaced.has(finding) ? "replace" : "report ";
			const key = `${action} ${finding.type}${finding.context ? ` (${finding.context})` : ""}`;
			const group = groups.get(key) ?? { count: 0, samples: [] };
			group.count++;
			if (group.samples.length < SAMPLES_PER_GROUP) {
				const where = relative(process.cwd(), file);
				group.samples.push(showValues ? `${where}: ${finding.value.slice(0, 80)}` : where);
			}
			groups.set(key, group);
		}
	}
}

const elapsed = Math.round(performance.now() - started);
console.log(`${files} ${files === 1 ? "file" : "files"}, ${(bytes / 1e6).toFixed(1)} MB, ${elapsed} ms`);
console.log(
	`Skipped: ${Object.entries(skipped)
		.map(([reason, count]) => `${reason}=${count}`)
		.join(", ")}\n`,
);
const sorted = [...groups.entries()].sort(([a, ga], [b, gb]) => a.localeCompare(b) || gb.count - ga.count);
for (const [key, group] of sorted) {
	console.log(`${String(group.count).padStart(7)}  ${key}`);
	for (const sample of group.samples) console.log(`           ${sample}`);
}
const replacements = sorted.filter(([key]) => key.startsWith("replace")).reduce((n, [, g]) => n + g.count, 0);
console.log(`\n${replacements} value(s) would be replaced`);
