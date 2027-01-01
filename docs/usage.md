# Usage

Pi Secret Scanner starts in `redact` mode with entropy detection off. Run `/secret-scanner entropy on` to opt in and `/secret-scanner entropy off` to turn it off again. Named rules work in either case. Settings and counters are process-local and return to their defaults when a new Pi process starts.

## Commands

```text
/secret-scanner                         Show status and counters
/secret-scanner off|warn|redact|confirm
/secret-scanner entropy on|off
/secret-scanner debug on|off
/secret-scanner reload                  Reload allowlist configuration
/secret-scanner reset                   Reset counters
```

## Modes

| Mode      | Behavior                                                                                                                                                               |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `redact`  | Replaces detected values before sending them to the model. This is the default.                                                                                        |
| `warn`    | Records findings but leaves content unchanged. Detected secrets can reach the provider.                                                                                |
| `confirm` | Shows each exact detected value and asks whether to redact or allow it once, for the session, or for the project. Without an interactive UI, it redacts automatically. |
| `off`     | Disables all scanning.                                                                                                                                                 |

Changing the mode or entropy setting clears the in-memory scan cache.

### Confirmation dialogs

Interactive confirmation dialogs intentionally show each complete detected value so you can decide whether it is actually secret. Duplicate values share one decision. Newlines, invisible formatting characters, and terminal control characters are escaped so they cannot alter the dialog layout.

Each value offers four choices:

- **Redact** replaces it for the current operation.
- **Allow once** leaves the value unchanged only for the current tool result or provider request. A later request, including one that replays the same history, asks again. Allowing a tool result into history does not authorize sending it to the provider.
- **Allow for this session** remembers an in-memory SHA-256 fingerprint across `/reload`. Starting, resuming, or forking another session, or quitting Pi, clears these allowances.
- **Always allow in this project** saves only a fingerprint in `.secret-scanner.local.json` and applies it immediately. The plaintext value is not persisted.

Closing or cancelling the dialog defaults to **Redact**. If the dialog fails, the scanner redacts all undecided values. Decisions apply per unique value, so allowing one finding does not allow unrelated findings in the same payload.

These values appear only in the explicit confirmation dialog. Ordinary status output remains value-free. The TUI dialog is also terminal output, so scrollback, terminal capture, and session recording can retain the displayed credentials. In RPC mode, the complete dialog is sent to the connected client and may appear in protocol or client logs. Without a UI, confirm mode redacts automatically and displays nothing.

## Visual feedback

The footer normally shows the current mode and the number of newly detected redactions. When a new value is replaced, the footer displays a warning for five seconds:

```text
🔐 REDACTED 1 secret • provider request • total:3
```

Tool-result redactions identify their source as `read result` or `bash result`. A newer redaction restarts the timer. Warn-only findings and allowed values do not trigger the indicator because no replacement occurred.

Counts represent newly scanned findings and redactions. Repeated content may be served from the bounded in-memory scan cache and is not counted again.

## Debug logging

Debug mode writes exact, newly detected values to standard error when they are replaced:

```text
/secret-scanner debug on
```

Example:

```text
[secret-scanner][debug] replaced GitHub Personal Access Token (classic) (regex) in provider request: "ghp_..."
```

Disable it after verification:

```text
/secret-scanner debug off
```

> [!WARNING]
> Debug output can expose credentials to terminal capture, process supervisors, CI systems, and Pi logs. Use it only with synthetic or revoked credentials. Debug mode is disabled by default and is not persisted between Pi processes.

Only fresh, uncached redactions are logged. Warn mode and allowed values do not log values because no replacement occurs.
