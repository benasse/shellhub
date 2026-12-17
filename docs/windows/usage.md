# SSH, file transfer, forwarding and Ansible

Install the agent using the [lifecycle guide](installation.md). Replace example
hostnames, namespace/device names and keys with your own values. Keep private keys,
inventories and server credentials outside Git. Verify the relay's SSH host key
through a trusted channel; the agent's outgoing HTTPS identity is a separate check.

## SSH and PowerShell

```sh
ssh -i ~/.ssh/shellhub_agent -l shellhub-agent@namespace.windows01 shellhub.example.com
ssh -T -i ~/.ssh/shellhub_agent -l shellhub-agent@namespace.windows01 shellhub.example.com 'Get-Date'
```

The login is the dedicated local account's exact short SAM name. Add
`-p <port>` when the relay uses a non-default SSH port. A terminal uses ConPTY;
exec without a terminal preserves separate output/error streams and exit codes
when the relay supports them. PowerShell runs from its system path without user
script profiles; its working directory is the account's initialized profile.
The standard browser terminal uses the same fixed account.

The agent terminates descendants on disconnect and on normal completion of the
main command. Persistent background work and Ansible asynchronous jobs are not
promised. No-PTY shell input is interpreted as a UTF-8 script after stdin closes.

## SFTP and modern SCP

```sh
sftp -i ~/.ssh/shellhub_agent shellhub-agent@namespace.windows01@shellhub.example.com
```

SFTP starts in the fixed account's profile. `/` enumerates drives; use forward
slashes and absolute paths such as `/C:/Users/shellhub-agent/file.txt`. Spaces and
Unicode are supported. Each channel has an independent working directory, and
native file operations enforce the process token's NTFS permissions. SFTP is not
restricted to the profile directory. Unix chmod/chown are not an NTFS ACL editor;
Windows access-denied errors may appear as generic SFTP `SSH_FX_FAILURE`.

Modern SCP clients using SFTP are supported. Legacy `scp -O` is outside scope.
OpenSSH transfers succeeded on the recorded bench, including earlier 64 MiB tests.
The Go SFTP client's older relay stalls remain a qualification limit; reducing
packets to 16 KiB was not a general solution. See [phase 4](implementation/phase-4.md).

## TCP forwarding

```sh
ssh -N -T -o ExitOnForwardFailure=yes -i ~/.ssh/shellhub_agent \
  -L 127.0.0.1:18080:localhost:8080 \
  -l shellhub-agent@namespace.windows01 shellhub.example.com
```

The client listens on its own loopback port 18080. The Windows agent opens the
destination connection to `localhost:8080` on Windows. Another destination can
name an address reachable from the Windows host, subject to its network policy.

```sh
ssh -N -T -o ExitOnForwardFailure=yes -i ~/.ssh/shellhub_agent \
  -D 127.0.0.1:1080 \
  -l shellhub-agent@namespace.windows01 shellhub.example.com
curl --socks5-hostname 127.0.0.1:1080 https://service.example.com/
```

OpenSSH implements SOCKS on the client and sends `direct-tcpip` channels, as with
`-L`. Remote DNS resolution uses the Windows host in the example. No extra Windows
listener or firewall rule is created. Only TCP is forwarded, not UDP. Session
restrictions remain active; `-R` and the ShellHub HTTP proxy are not enabled.

## Ansible

Use the standard SSH connection plugin, PowerShell shell and SFTP transfer method.
The [inventory example](../../tests/windows/ansible/inventory.example.yml) includes
strict host-key verification. Set a remote temporary directory writable by the fixed
account. Ansible must know that the remote shell is PowerShell, not a Unix shell.

```yaml
windows:
  hosts:
    windows01:
      ansible_host: shellhub.example.com
      ansible_user: shellhub-agent@namespace.windows01
  vars:
    ansible_connection: ssh
    ansible_shell_type: powershell
    ansible_ssh_transfer_method: sftp
    ansible_ssh_private_key_file: ~/.ssh/shellhub_agent
```

```sh
ansible windows -i inventory.yml -m ansible.windows.win_ping
```

Recorded qualification used Ansible Core 2.19.4, ansible.windows 3.2.0, Python 3.13.5
and Debian OpenSSH 10.0p2, with ShellHub v0.33.0 for the final full requalification.
The supported-module list lives in the [overview](README.md#supported-features).
Microsoft OpenSSH is the server covered by Ansible's [official Windows SSH guide](https://docs.ansible.com/projects/ansible/latest/os_guide/windows_ssh.html);
this embedded Go server has independent, narrower qualification.

For a disposable test host, [qualify.yml](../../tests/windows/ansible/qualify.yml)
requires a random 32-hex-character run ID, expected username, payload and SHA256,
and the service fixture built from
[service_fixture_windows.go](../../tests/windows/ansible/service_fixture_windows.go).
The playbook creates/removes only marked test directories, registry keys and a
uniquely named service. [parallel.yml](../../tests/windows/ansible/parallel.yml)
uses at least four aliases of the same host with `-f 4` to check overlapping work
and isolated results through SSH multiplexing.

Do not run account/service/ACL qualification on an unrelated workstation. Reboot,
Windows Update, delegated credentials and asynchronous jobs need separate VM tests.
