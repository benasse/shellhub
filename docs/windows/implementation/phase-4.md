# Phase 4: file transfer

Recorded on December 12, 2026, on Windows 11 build 26300 under a dedicated local
administrator service account, using ShellHub v0.25.1/V2.

The embedded `github.com/pkg/sftp` v1.13.13 server used native Windows file operations
under the fixed process token. No external OpenSSH dependency or process-wide working
directory change was introduced. The profile was the initial directory, `/` listed
drives and `/C:/...` provided absolute paths. Only the `sftp` subsystem without PTY
was accepted. Modern SCP used SFTP; legacy SCP remained outside scope.

## Recorded verification

- Thirty-seven native tests passed: eighteen session/SFTP, fifteen authentication/
  configuration and four entry-point tests. Operations covered listing, stat,
  rename, truncation, timestamps, deletion, Unicode, parallel channels and NTFS denial.
- Embedded local SSH completed 64 MiB SHA256 round trips. Windows OpenSSH 9.5p2
  SFTP/modern SCP worked through the relay, including a 64 MiB SCP round trip.
- The 64 MiB SCP payload hash was
  `559ecb57d5a53ee82c3e3d5efc393ee8dd9c852454707f43ef88f9df7bf87597`.
- Windows static checks and targeted Linux checks passed with the recorded upstream
  heredoc exclusion. Temporary keys, service and account were removed; identity and
  bench data were preserved. No server patch or Windows reboot was performed.

## Compatibility limits retained

Windows access denial can surface as generic SFTP `SSH_FX_FAILURE`; native denial
was verified separately. Unix chmod/chown are not an NTFS ACL management interface.
The Go client stalled with default 32 KiB packets through the old relay. With
16 KiB packets, 1 MiB operations passed but a 64 MiB transfer still stalled. Local
SSH and OpenSSH clients behaved differently, so smaller packets were not declared
a general workaround. Large Go-client transfers were not cleared by the later
1 MiB Ansible success. Other Windows/server/transport combinations remained unqualified.

Prototype `1.0.0-phase4`, SHA256:
`a7cbe46076dcd14f7494e906fecfdc2b542f4edb2d16ded2616ba6c681d806fa`.

Continue with [phase 5](phase-5.md).
