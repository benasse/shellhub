# Phase 3: PowerShell sessions

Recorded on December 12, 2026, including a temporary native service running as a
dedicated local administrator and real sessions through ShellHub v0.25.1/V2.

The implementation added the system PowerShell 5.1 shell, UTF-16LE/Base64 command
delivery, UTF-8 stdin, native/PowerShell exit codes and ConPTY. Commands joined
kill-on-close Job Objects before executing; per-channel contexts isolated concurrent
sessions. An isolated helper delivered console Ctrl+C without changing the agent's
global console state. Profile/TEMP selection and removal of `SHELLHUB_*` environment
variables were checked. SYSTEM and mismatched accounts were rejected.

## Recorded verification

- Thirty-three native tests passed, including fourteen session/terminal tests,
  fifteen authentication/configuration tests and four entry-point tests. The same
  set passed under the dedicated service account.
- Unicode, stdin, large output, exit codes, ConPTY resizing, Ctrl+C/SSH INT, four
  simultaneous sessions and child cleanup after disconnect/service stop were checked.
- Key revocation denied a new connection while leaving an established command open.
- Windows static checks and targeted Linux checks passed with the previously
  recorded upstream heredoc exclusion. Temporary service/account/key resources were
  removed; identity, profiles and bench data were preserved.

## Historical relay limitation

Native sessions separated stdout/stderr, but the v0.25.1 relay merged them into stdout.
This prevented an end-to-end separation claim on that server. A temporary workaround
was used during [phase 6](phase-6.md), then removed after the v0.33.0
[requalification](qualification.md#server-upgrade-december-14).
The upstream fix is tracked in [PR 6834](https://github.com/shellhub-io/shellhub/pull/6834).

Prototype `1.0.0-phase3`, SHA256:
`44bf08449af2b4ec32e91963ecc781a4e2f633ed8c3f9f07d03795dc34244451`.

Continue with [phase 4](phase-4.md).
