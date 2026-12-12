# Pi Secret Scanner

[![CI](https://github.com/koopycat/pi-secret-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/koopycat/pi-secret-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A [Pi coding agent](https://github.com/earendil-works/pi) extension that scans tool output and outgoing LLM requests for credentials and replaces them before sending the request.

> [!IMPORTANT]
> The scanner can miss secrets or flag harmless text. Keep credentials out of prompts, files, logs, and shell output even when scanning is enabled.

## How it works

The scanner checks:

- text from Pi's `read` and `bash` tools before it enters the conversation;
- conversation context before Pi builds the provider request, in `redact` mode; and
- the final provider request before Pi sends it to the LLM.

It replaces secrets with placeholders such as `[REDACTED:AWS_ACCESS_KEY_ID]`. Detection uses rules for known credential formats and entropy checks for unknown secrets. Entropy detection is on by default. Some ambiguous entropy findings are counted but left unchanged to avoid corrupting public identifiers or encoded data.

## Install

You need Pi `0.99.2` or newer (`@earendil-works/pi-coding-agent`).

```bash
pi install git:github.com/koopycat/pi-secret-scanner@v0.2.5
```

This command pins the installation to `v0.2.5`. To upgrade, choose a newer tag from [Releases](https://github.com/koopycat/pi-secret-scanner/releases).

To remove it:

```bash
pi remove git:github.com/koopycat/pi-secret-scanner@v0.2.5
```

Pi packages run code on your machine. Review a package's source before installing it.

## Usage

The scanner starts in `redact` mode. Inside Pi, check the mode and counters with:

```text
/secret-scanner
```

| Mode      | Behavior                                                                                                       |
| --------- | -------------------------------------------------------------------------------------------------------------- |
| `redact`  | Replaces detected secrets before sending them. **Default.**                                                    |
| `warn`    | Records detections but sends content unchanged.                                                                |
| `confirm` | Shows detected values and asks before redacting in interactive sessions; falls back to redaction without a UI. |
| `off`     | Disables scanning.                                                                                             |

```text
/secret-scanner off|warn|redact|confirm
/secret-scanner entropy on|off
/secret-scanner debug on|off
/secret-scanner reload
/secret-scanner reset
```

While scanning is on, the Pi footer shows the mode and briefly flags new redactions. A new Pi process resets the mode, counters, and entropy setting. In `confirm` mode, you can redact each value or allow it for the current scan, the session, or the project. Later scans can ask again after "allow once." Cancelling redacts the value. Session allowances survive Pi's `/reload` but clear when you start, resume, or fork another session. The scanner stores project allowances as SHA-256 fingerprints in `.secret-scanner.local.json`, without the plaintext values. In Git repositories, it excludes this file through Git's local `info/exclude`.

Debug logging is off by default. When enabled, it writes exact values to standard error for new, uncached redactions. Confirmation dialogs also show exact values. Terminal capture and client logs can retain these credentials. Use debug mode only with synthetic or revoked credentials.

See [Usage](docs/usage.md) for footer behavior, commands, and debug logging.

## Configuration

The scanner reads allowlists from the session's working directory. Create `.secret-scanner.json`:

```json
{
	"whitelist": {
		"values": ["exact-synthetic-secret"],
		"paths": ["^test/fixtures/"]
	}
}
```

If `.gitleaks.toml` has a non-empty supported allowlist, the scanner uses it instead of `.secret-scanner.json`. It also loads `.secret-scanner.local.json`, adding its entries to the chosen allowlist.

Run `/secret-scanner reload` after changing configuration. Never add real credentials to an allowlist.

See [Configuration](docs/configuration.md) for all fields, precedence rules, and Gitleaks compatibility.

## Security boundaries

- The scanner can miss secrets and flag harmless text.
- Only `read` and `bash` results are scanned immediately. Text from other tools is checked at the final provider request.
- The scanner leaves recognized file-path fields, typed image bytes, and provider replay signatures unchanged.
- `warn` mode lets secrets reach the provider.
- Path allowlists skip immediate `read` result scanning. Context and final provider-request scanning still apply.

See [Detection and security](docs/detection.md) for credential categories, entropy checks, exclusions, and false-positive controls.

## Development

```bash
pnpm install
pnpm check       # Formatting, lint, typecheck, and unit tests
pnpm smoke       # End-to-end test with a real Pi process
```

`pnpm smoke` runs a real Pi session against a deterministic local provider. You do not need an LLM API key.

Run individual checks with `pnpm test`, `pnpm typecheck`, `pnpm lint`, or `pnpm format:check`. Use `pnpm test:watch` to rerun tests as you edit and `pnpm format` to apply formatting.

## License

[MIT](LICENSE)
