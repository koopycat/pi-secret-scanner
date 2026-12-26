# Configuration

Pi Secret Scanner loads project configuration from the session's working directory at startup. Run the following command after editing a configuration file:

```text
/secret-scanner reload
```

Never commit real credentials in allowlist files.

## Native configuration

Create `.secret-scanner.json`:

```json
{
	"whitelist": {
		"values": ["exact-synthetic-secret"],
		"value_hashes": ["sha256:0123456789abcdef..."],
		"value_regexes": ["^test_[A-Za-z0-9]{24}$"],
		"paths": ["^test/fixtures/"],
		"disable_rules": ["Generic Password Assignment"]
	}
}
```

| Field           | Behavior                                                                                                     |
| --------------- | ------------------------------------------------------------------------------------------------------------ |
| `values`        | Skips an exact detected value. Do not use for real credentials.                                              |
| `value_hashes`  | Skips values with matching `sha256:<hex>` fingerprints without storing plaintext.                            |
| `value_regexes` | Skips detected values matching a JavaScript regular expression.                                              |
| `paths`         | Skips immediate `read` tool-result scanning for matching paths. The final provider request is still scanned. |
| `disable_rules` | Disables named scanner rules. Use this only when their protection is not needed.                             |

Problems are shown in Pi when the session starts and on `/secret-scanner reload` (standard error without a UI). Invalid regular expressions and patterns that match the empty string are ignored individually. Invalid JSON or TOML drops only that file.

## Local decisions from confirm mode

Choosing **Always allow in this project** in confirm mode writes only a SHA-256 fingerprint to `.secret-scanner.local.json`. The file is created with owner-only permissions. In a Git repository, including a linked worktree, the scanner adds it to the `info/exclude` file resolved by Git without editing the shared `.gitignore`; this package also ignores the filename itself.

The local file is merged with the primary configuration. It is intentionally separate from `.secret-scanner.json`, which remains suitable for reviewed, shareable configuration. Never commit the local file or put plaintext credentials in either file.

If the local file is malformed, tracked, or not ignored because a project rule overrides `info/exclude`, the scanner refuses to save the decision and keeps the value redacted.

If another process is saving a decision, the scanner waits briefly and then keeps the value redacted. A lock is never removed based on age. If a crashed process left `.secret-scanner.local.json.lock` behind, remove it only after confirming that no Pi process is saving decisions in that project.

## Gitleaks allowlist compatibility

The scanner recognizes a subset of `.gitleaks.toml` allowlist configuration:

```toml
[allowlist]
stopwords = ["exact-synthetic-secret"]
regexes = ['''^test_[A-Za-z0-9]{24}$''']
paths = ['''^test/fixtures/''']
```

Both `[allowlist]` and `[[allowlists]]` are accepted. The supported fields are:

| Gitleaks field | Scanner behavior                            |
| -------------- | ------------------------------------------- |
| `stopwords`    | Exact, case-sensitive values only.          |
| `regexes`      | Applied to detected values.                 |
| `paths`        | Applied to paths passed to the `read` tool. |

Unlike Gitleaks, a stopword inside a longer credential does not allow it. Use a narrowly anchored regex for deliberately variable values. Only OR groups are supported. Groups with other conditions, such as `AND`, are skipped with a warning rather than applied more broadly.

This is allowlist compatibility, not general Gitleaks configuration support. Rule definitions and other Gitleaks settings are ignored. Expressions use JavaScript's regular-expression engine. Leading `(?i)`, `(?m)`, and `(?s)` flags are translated. Expressions with unsupported leading flags are ignored with a warning.

## Precedence

All sources are merged: `.gitleaks.toml`, `.secret-scanner.json`, and `.secret-scanner.local.json`. A value, path, or rule allowed by any of them is allowed.
