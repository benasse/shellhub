# Phase 6: Ansible over SSH

Recorded on December 12–13, 2026, from Debian WSL to Windows 11 build 26300 and
PowerShell 5.1, initially through ShellHub v0.25.1/V2. The controller used Ansible
Core 2.19.4, ansible.windows 3.2.0, Python 3.13.5 and OpenSSH 10.0p2.

The standard SSH plugin, PowerShell shell and SFTP transfer method were retained;
no Ansible or server files were modified. Current instructions and links to the
test fixtures live in [usage](../usage.md#ansible).

## Recorded verification

The main playbook completed 36 tasks with no failures or unreachable hosts:

| Modules | Evidence |
| --- | --- |
| `win_ping`, `win_whoami` | Fixed account and elevated token |
| `win_command`, `win_shell` | Unicode, UTF-8 stdin, output/errors and nonzero exit codes |
| `win_copy`, `win_file` | Unicode paths, 1 MiB binary SHA256, idempotent second copy and cleanup |
| `win_regedit` | Isolated DWORD create/read/remove |
| `win_service` | Disposable service create/start/restart/stop/remove |
| Parallel SSH work | Four distinct processes with overlapping execution and isolated output |

The disposable service used a unique `NT SERVICE\...` virtual account. This avoided
a localized LocalService name issue observed with the installed collection; neither
the collection nor shared LocalService privileges were changed. Seventeen native
session/bootstrap tests also passed at that point. Temporary service, registry,
directory, key and controller multiplexing resources were cleaned up.

## Retired workaround

The old relay merged stderr/stdout, and nested PowerShell progress CLIXML interfered
with Ansible bootstrap responses. A narrowly scoped temporary Windows path recognized
Ansible's framing and executed the payload directly while preserving UTF-8/NUL input
records and exit codes. It was explicitly removed on December 14 after the server
upgrade and full requalification. Current code uses the ordinary PowerShell path;
the two functional UTF-8/multipart input tests remain.

Reboot, Windows Update, delegated credentials and asynchronous jobs were not qualified.
The large Go SFTP client limitation also remained open.

Prototype `1.0.0-phase6`, SHA256:
`fcc1441d157266f65168b25111b23356798072539e0230775779a85002f20968`.

Continue with [follow-up qualification](qualification.md).
