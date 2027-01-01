# Detection and security

Pi Secret Scanner is a heuristic safety net. It reduces the chance of sending credentials to an LLM provider, but it cannot guarantee that every secret is detected. Keep secrets out of prompts, source files, logs, and command output whenever possible.

Interactive `confirm` mode intentionally displays complete detected values in its selection dialog so you can make an informed per-value decision. Values are escaped to prevent control and invisible formatting characters from altering the dialog. “Allow for this session” and “Always allow in this project” retain only SHA-256 fingerprints; the project choice uses the local `.secret-scanner.local.json` file. They remain hidden from ordinary status output; debug logging is the separate, explicitly enabled exception. Terminal scrollback or capture can retain TUI dialogs, and RPC clients receive the complete dialog contents, which may be retained in protocol or client logs.

## Scan points

The extension scans at two boundaries:

1. Text results from every Pi tool are inspected before they enter conversation history.
2. The final provider payload is inspected before it leaves the machine.

If no tool text changes, Pi retains the tool's structured output for programmatic callers. When text is redacted, Pi drops the original structured output because it may still contain the secret.

In `redact` mode, conversation context is also sanitized before provider payload assembly. A bounded, process-local cache reuses sanitized text based on a SHA-256 fingerprint; original secret values are not retained as cache keys. The cache is cleared when the session, mode, entropy setting, or allowlist changes.

Lockfiles get the same checks as other files. The scanner recognizes public integrity hashes by their format and context, not by trusting a filename. Credential keys in text and structured payloads take precedence.

## Working with placeholders

While `redact` or `confirm` mode is active, the extension appends a short note to the system prompt: placeholders are opaque, must not be guessed, and must not be written into files.

Pi's `edit` and `write` tools cannot introduce a placeholder the scanner emitted this session. They may preserve existing literal lines, ignoring surrounding whitespace, but cannot copy a placeholder from an example into a credential field. Each edit is checked against its own original text. The guard survives `/reload`. It does not cover shell commands or other tools that can modify files.

This also applies to examples in documentation. Changing the wording on a line containing a literal placeholder can be blocked even if the placeholder itself is unchanged. Edit the surrounding lines separately, or make the change manually.

## Named rules

Named regular-expression rules detect:

- private keys;
- AWS, GitHub, Google, Stripe, Slack, Twilio, npm, Telegram, SendGrid, Mailchimp, Heroku, Databricks, OpenAI, and Anthropic credentials;
- JSON Web Tokens;
- generic password, secret, token, and API-key assignments; and
- URLs containing credentials.

Named rules take precedence over overlapping entropy findings.

## Entropy detection

Entropy detection is off by default. Run `/secret-scanner entropy on` to look for unknown high-entropy values in the current Pi process. The heuristic deliberately ignores common safe shapes such as UUIDs, timestamps, placeholders, and filesystem paths.

High entropy is evidence, not proof, so ambiguous candidates are handled conservatively:

- High-entropy hexadecimal or mixed values in generic metadata fields such as `id`, `digest`, `checksum`, `hash`, and `fingerprint` can be reported without replacement.
- Pure-hex filesystem segments are ignored.
- Hash-like URL path segments and standalone hexadecimal values of MD5 length or longer in free prose can be reported without replacement, except canonical lowercase 40-character Git SHA-1 object IDs, which are ignored.
- Ambiguous Base64 candidates can be reported without replacement.
- Base64 is automatically redacted when it appears in an immediate credential assignment, a recognized authentication context such as `Authorization: Basic`, or canonically decodes to content containing a named secret, private key, or credential assignment.
- Canonically decoded prose, source, JSON, and recognized binary file signatures are not automatically redacted.

Credential-bearing context takes priority over these public-identifier safeguards.

## Public identifiers

The scanner ignores narrowly recognized public identifiers in their expected contexts:

- lowercase 40-character SHA-1 Git object IDs by canonical shape, including bare command output, and lowercase 64-character SHA-256 Git object IDs in explicit Git metadata positions;
- canonical Docker/OCI `sha256:<64 lowercase hex>` digests;
- lowercase 64-character Docker image or container IDs under explicit ID labels;
- canonical `docker-desktop://dashboard/build/<builder>/<target>/<id>` links;
- Subresource Integrity digests (`sha1-`, `sha256-`, `sha384-`, `sha512-`) with the exact digest length, as used by npm lockfiles and Nix `hash`/`narHash` attributes;
- Nix store entries (`<32-character Nix base32 hash>-<name>` after a store directory), PATH-style path lists, and `-flag=/path=/path` path mappings; and
- a single host label directly after a URL scheme, such as `https://docs-site.example`.

Canonical lowercase 40-character SHA-1 values are ignored even without Git-specific context because Git commands commonly print bare object IDs. Lowercase 64-character SHA-256 values require explicit Git context. Credential assignments such as `token=<40-hex>` and `secret=sha256:<64-hex>` always take precedence and remain detectable. Named credential rules are unaffected.

Credential context comes from the value's own key or its assignment chain (`token=sha256:<value>`). An array under a credential key retains that context across elements and nested arrays, not across sibling fields. For serialized text, the scanner looks back at most 1,024 characters for the key. An unrelated `PASSWORD=` line does not turn the values below it into credentials.

## Intentionally unmodified data

The provider-payload walker leaves these values unchanged:

- strings under recognized filesystem-path keys;
- image bytes in typed image content; and
- Pi's `thinkingSignature`, `textSignature`, and `thoughtSignature` fields in typed content, and the corresponding Anthropic, Bedrock, and Gemini replay signatures in outgoing requests.

Opaque signatures are required for provider replay and can become invalid if modified. Image bytes are not text. Avoid placing credentials in these fields.

## Reducing false positives

To find false positives, run the scanner over files that should contain no secrets:

```bash
pnpm fp-report ~/src/some-project        # counts and file names only
pnpm fp-report ./ci-output --entropy     # include entropy-based findings
pnpm fp-report ./ci-output --show-values # also prints truncated values
```

The report skips symbolic links, unreadable entries, binary files and files over 2 MiB. Check the `Skipped` counts before interpreting the results. Excluded directories and `.env` entries count once each, not once per descendant.

Every `replace` line in the output is a false positive worth a synthetic sample in `fixtures/benign/`; the test suite asserts that nothing in that directory is replaced.

Use these controls in order:

1. Add a narrow exact-value or regular-expression allowlist for the project.
2. If you opted into entropy detection, turn it off again with `/secret-scanner entropy off` while retaining named credential rules.
3. Disable one noisy named rule with `disable_rules` only when its protection is unnecessary.

See [Configuration](configuration.md) for allowlist formats. If necessary, use debug logging only with synthetic or revoked values; see [Usage](usage.md#debug-logging).
