# Phase 0: feasibility

Recorded on December 12, 2026. The initial reference was
`a402b6bcde47b0771f7731ca71285ab4557f2866`; Go 1.27.4 was available through Debian WSL.

The first CGO-free `windows/amd64` build exposed Unix-only dependencies:
`syscall.ARPHRD_ETHER` in network detection, Unix locking/time structures in `utmp`,
and Unix credentials in native command execution. `/proc`, `/etc`, process groups
and Unix signals also needed isolation behind platform-specific implementations.

The agreed direction was a native `shellhub-agent.exe`, local compilation and an
outgoing ShellHub connection. ConPTY, SFTP, exec and the Windows service still needed
prototypes. No service, local account or real-server enrollment was created in this phase.
Other Windows releases remained unqualified. Reboot, Windows Update and destructive
cleanup were reserved for disposable environments.

Continue with [phase 1](phase-1.md).
