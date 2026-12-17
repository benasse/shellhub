# Phase 1: native build and registration

Recorded on December 12, 2026, using Windows 11 Home build 26300 AMD64,
PowerShell 5.1.26100.10248 and ShellHub v0.25.1.

Platform-selected files isolated Unix network/account/session dependencies. The
Windows entry point used native version detection, Windows configuration/key paths,
the common registration client and outgoing transport. Initial identity selection
used the active non-loopback interface with the smallest index, unless explicitly
configured; `<key>.identity` persisted it across interface changes. Conflicting or
empty persisted identities were rejected.

SSH authentication and sessions were deliberately denied in this build. The
`-registration-check` command performed authorization/status lookup then exited.
An old server's missing status route (404/405) could report `status=unavailable`
after successful authorization; TLS, authentication and transport errors remained fatal.

## Recorded verification

- Windows AMD64 build without CGO and native execution succeeded.
- Five Windows persistence/path/access tests and four registration compatibility
  tests passed.
- Real registration succeeded with both V1 and V2 settings, keeping the key,
  identity and the same pending device. This did not qualify actual tunnel sessions.
- Linux compilation and targeted component tests passed. Host tests required root;
  `TestDisconnect_KillsTheCommandsBackgroundChildren/heredoc` also failed on an
  untouched upstream reference and was recorded separately.
- No Windows service or account was created. TLS verification stayed enabled and
  no endpoint protection was disabled; native execution used the isolated test host.

The prototype executable SHA256 was
`86df805bc0107441d3de02e590fd7efb32510cbbb5c4cc8dbb49a9dd075af82e`.
The Windows agentd test executable was
`0af59f9220702fdb1d065d927b57ab0d60ec083711ff73f3d0baf8e77539ae47`;
the entry-point test executable was
`98011ba6beaeb9c1c3d6ed48607b657c4fe78248ba72fe62261b29a34bbee94b`.

Continue with [phase 2](phase-2.md).
