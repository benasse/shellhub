# Phase 2: authentication

Recorded on December 12, 2026, on the same Windows 11/PowerShell 5.1 bench with
ShellHub v0.25.1. This phase permitted public keys only; passwords and TCP forwarding
were added later. See [current security behavior](../security.md).

The fixed exact login, HTTPS requirement and fresh signed API authorization were
implemented. Requests were bound to the connection with a ten-second timeout;
API failure, refusal or invalid signatures denied access. Shared RSA/SHA256
authorization logic moved into `agent/server/modes/keyauth` while the Unix host
kept its account checks. The protocol's legacy fingerprint field was preserved.

Unsupported forwarding, agent/X11 requests and direct proxy-handler calls were
rejected. A channel adapter filtered requests accepted too early by the pinned SSH
fork, without changing that dependency. Windows dependency inspection confirmed
that Unix account/host/container/utmp packages were absent from the agent build.

## Recorded verification

- Nineteen native tests passed: fifteen agentd tests and four entry-point tests.
  They covered login variations, unknown/revoked keys, invalid signatures, API timeout,
  invalid TLS certificates, forwarding denial and identity persistence.
- Real key authentication worked over V1 and V2. Revocation blocked new connections
  while existing ones stayed open. The final agent created no TCP listener.
- Commands were still refused pending phase 3. No Windows account was created.
- Targeted Linux tests and Windows `go vet` passed, retaining the explicitly recorded
  upstream heredoc exclusion. Temporary keys were revoked and processes stopped;
  the device identity remained preserved.

Prototype `1.0.0-phase2`, SHA256:
`b12065ba74061ed9f7955eedf727b6de624b5519892125805b8efd8eb8b6dd05`.

Continue with [phase 3](phase-3.md).
