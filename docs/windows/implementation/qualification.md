# Follow-up qualification

The detailed results below come from the Windows 11 build 26300 bench, not a claim
that every test has been rerun against the latest packaging changes.

## Additional environment confirmation

The project maintainer reports that the agent also works on **Windows Server 2022
Standard, build 20348**. This records confirmed operation on that environment,
without attributing the Windows 11 suite's individual test results to Server 2022
or claiming full feature, update, rollback and reboot coverage there.

## Server upgrade: December 14

The server API reported ShellHub v0.33.0. After the server-side SSH port was restored,
the agent was updated while preserving its account, configuration and identity.
Real stdout/stderr separation was checked. The Ansible-specific `encoded_windows.go`
workaround and recognition branch were removed; ordinary PowerShell execution and
the functional UTF-8/multipart regression tests were retained.

Native session tests and Windows `go vet` passed. Real SSH checks covered Unicode,
separate streams, stdin, exit codes, profile, ConPTY resizing, Ctrl+C/INT, four sessions
and child cleanup. The 36-task Ansible suite and four-worker multiplexing check
passed without failures. No Windows reboot or update was performed; 64 MiB Go-client
SFTP through the new relay was not requalified.

Build `1.0.0-server033`, SHA256:
`5080c8510e9900b32adec838031d45f4541cd8708b07ae0c5491a5a20c990e0b`.

## Filesystem hardening: December 16

Native directory creation and key creation applied protected ACLs atomically, rather
than creating permissive objects then repairing them. Six native key/exclusive-create
tests and eighteen Windows agentd tests passed. A real standard-user token verified
that an attacker-controlled directory stayed refused with a pre-opened WRITE_DAC
handle, console keys could not be read/written, and protected configuration could
not be opened for writing. The temporary test account/resources were cleaned up.

The existing service update preserved identity/configuration and restored the tunnel.
Real interactive/exec SSH, a 1 MiB OpenSSH SFTP SHA256 round trip and an Ansible
installation check passed. No personal ACL changes or Windows reboot were performed.
The production helper is compiled Go; only the qualification script compiles its
small C# helper in a private test directory. Current rules are in [security](../security.md).

The [ACL qualification script](../../../tests/windows/acl-security.ps1) requires a
deliberately isolated elevated bench and compiled key tests; it creates a real
temporary standard account and marked files. Inspect its inputs before use.

## TCP forwarding: December 16

Local/dynamic forwarding was enabled without weakening session-request restrictions.
Twenty-eight native checks covered authentication/security, TCP channels, PowerShell
and SFTP paths. Targeted Linux tests and Windows vet passed. Real OpenSSH checks
covered `-N -L`, `-N -D` with DNS, four concurrent channels, complete responses after
TCP half-close and destination cleanup after disconnect. Real shell, terminal,
1 MiB SFTP SHA256 and a six-task read-only Ansible installation check passed.

Only loopback test targets were created; no additional permanent account/service or
firewall rule was needed. Test targets stopped and temporary keys were revoked.

## Local-account password authentication: December 16

The Windows mode accepted `publickey` and `password` for the same dedicated local
account. Native tests covered accepted/refused passwords, invalid login/secret
formats, mismatched SIDs, native errors, token closure and cleared temporary buffers.
The Windows call used domain `.` and `LOGON32_LOGON_NETWORK`; the returned token
was not used for impersonation or command execution.

A temporary local administrator account and service with an initialized profile
were tested through the real relay in a compatible legacy namespace. Password
authentication, expected account/SID/elevation, PowerShell and SFTP SHA256 checks
succeeded. A temporary key succeeded before revocation and was refused afterward;
password authentication remained available. A wrong test-account password was refused.

The test password was supplied through stdin, not command-line arguments. Temporary
accounts, services, devices and keys were removed. Two loaded profiles were retained
at the time for normal cleanup after Windows released their hives; no forced unload
or reboot was used. A loopback-only management bridge was closed after qualification.
The production account's password was never changed by these tests.

The [password probe](../../../tests/windows/password-probe/main.go) and
[Windows scenario](../../../tests/windows/password-auth.ps1) contain the local-account
qualification tools retained in this branch.

## Documentation and packaging: December 17

Windows documentation was consolidated in English, with one support overview and
separate operational/history guides. The release tooling packages an explicit set
of files and prepares keyless Cosign signing through a disabled GitHub workflow.
The packaging checks cover content hashes, required files, private-file exclusion,
archive tampering, unsafe/duplicate checksum entries and refusal of missing signatures.
The native password cleanup test observes successful closure of the real token rather
than querying a closed handle, which raised a Windows invalid-handle exception on
the local host. This work alone does not produce a signed or fully requalified release.
