# Accounts, authentication and filesystem security

The [support overview](README.md) contains the Linux/Windows comparison and feature
matrix. This guide defines the Windows identity and file-protection model.

## One fixed process account

Each instance permits the exact short SAM login in `SHELLHUB_WINDOWS_USERNAME`.
Qualified names, UPN aliases and other logins are rejected. PowerShell, SFTP and
TCP forwarding always use the existing process token; the agent never switches
to the SSH client's Windows identity.

Before enabling sessions and before commands/file transfers, the agent checks the
resolved local account against its process SID and verifies that the resolved
account belongs to the local computer. It requires an initialized profile and effective administrator privileges.
SYSTEM and identity mismatches fail closed. All accepted sessions therefore share
the fixed account's administrator privileges; NTFS checks are not a sandbox.

For the dedicated local account, service startup credentials and SSH credentials serve
different purposes. The former start the Windows process; the latter authorize
each connection. An SSH key does not start a Windows service. Password changes
must also be reflected in the service's credentials before its next startup.
AD account support is outside the scope of this branch.

The installer generates a secret without disclosing it. To choose a known password
on an existing installation, stop the service, set the dedicated local account's
password, update the same password in the service's **Log On** properties in
`services.msc`, then restart and verify reconnection. Changing only the account
password can prevent service startup. This procedure does not retrieve the generated
secret, and the release process does not change an installed account's password.

## Public keys and passwords

Public-key authentication requests a fresh signed authorization from ShellHub,
with a connection-bound timeout of ten seconds. An unavailable API, refusal,
missing response or invalid signature denies this method. The wire protocol's
legacy MD5 key identifier is retained for compatibility; the authorization statement
is verified with RSA/SHA256. No authorization cache is shared across connections.

The configured Windows password can also authenticate that same fixed account
when the client and relay offer `password`. In this repository, the relay exposes
that method for legacy namespaces. For example, OpenSSH can use
`PreferredAuthentications=publickey,password`; `BatchMode=yes` prevents prompting.
A valid authorized key does not need the Windows password. A failed key attempt
can be followed by a password attempt if the SSH client selects that sequence.

Windows verifies passwords using `LogonUserW`, domain `.` (the local SAM) and
`LOGON32_LOGON_NETWORK`. The returned SID must match the process SID; the token
is immediately closed and never impersonated or used to launch commands. Temporary
UTF-16 buffers are cleared. Go cannot guarantee erasure of the immutable password
string received from the SSH library. Passwords and derived secrets are not logged.
The submitted password does not change the service's outbound network credentials.

Windows account lockout, expiry and disabled-account rules apply. Avoid deliberate
bad-password tests on real accounts. Revoking a key prevents new connections using
that key; it does not terminate established sessions or disable password access.
`SHELLHUB_SINGLE_USER_PASSWORD` and `SHELLHUB_SIMPLE_USER_PASSWORD` are rejected.
Service configuration does not accept additional AD account settings.

## Network and process boundaries

Windows configuration requires HTTPS without embedded credentials; TLS certificate
validation is never disabled. The outgoing ShellHub transport needs no inbound
agent port. Local/dynamic TCP forwarding uses the host's routing, DNS and firewall
under the fixed account. It can reach services available to that host; it is not
limited to the account's profile directory.

SSH agent forwarding, X11, remote TCP forwarding, streamlocal forwarding and the
ShellHub HTTP proxy are not enabled. The adapter rejects agent/X11 requests before
the pinned SSH fork's default handler. Each session has a separate channel context
and process job; Ctrl+C uses an isolated helper rather than changing the agent's
global console attachment. `SHELLHUB_*` configuration variables are removed from
command environments, and client-supplied variables do not override PATH/profile.

## Protected files

Fresh install/data directories must be absent. Native `CreateDirectoryW` applies a
protected SYSTEM/Administrators DACL at creation; a directory appearing concurrently
causes failure. The scripts validate ownership, permissions and ancestors before
trusting a managed manifest. Fixed local drives are required; reparse points,
alternate data streams and untrusted custom parents are rejected.

Private keys are created exclusively with a native security descriptor. Their DACL
is checked before any key bytes are written, allowing only the current account,
SYSTEM and administrators. Ancestors are checked and held without write/delete
sharing during key access. Existing unsafe keys, multiple hard links and reparse
paths are rejected rather than silently repaired. Protected console and service
configuration files are checked before reading.

Tightening ACLs does not revoke a previously opened handle or restore a leaked
key's confidentiality. Keep an existing identity while investigating its origin
and exposure; arrange a separate identity replacement if required. Do not delete
device keys simply to bypass a protection error.

## References

- [Service user accounts](https://learn.microsoft.com/en-us/windows/win32/services/service-user-accounts)
- [Service-logon policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/log-on-as-a-service)
- [LogonUserW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonuserw)
- [Qualification and outstanding checks](implementation/README.md)
