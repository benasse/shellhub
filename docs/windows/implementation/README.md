# Implementation and qualification history

Windows support was developed with AI assistance, in incremental phases, against
the existing ShellHub agent. These notes summarize recorded work from December
12–17, 2026; they are historical evidence, not fresh test results or instructions
to reproduce obsolete security settings. Current behavior lives in the
[Windows support overview](../README.md) and its operational guides.

This branch follows the local-account implementation from the former
`windows/integration` branch at `5b48a072d`, now named `window`.

## Phases

| Phase | Purpose | Recorded outcome |
| --- | --- | --- |
| [0: feasibility](phase-0.md) | Identify Unix dependencies and define boundaries | Windows-specific network, account and process implementations required |
| [1: native build and registration](phase-1.md) | Build AMD64, persist identity, register through HTTPS | Native registration with V1/V2; SSH deliberately unavailable at this stage |
| [2: authentication](phase-2.md) | Reuse signed ShellHub authorization and deny unsupported requests | Fresh key authorization, TLS checks and rejection tests |
| [3: PowerShell sessions](phase-3.md) | Exec, ConPTY, signals and child-process cleanup | Native and real-relay sessions; old relay stream-merging issue identified |
| [4: file transfer](phase-4.md) | Embedded SFTP and modern SCP | NTFS checks and OpenSSH transfers; Go-client relay limitation recorded |
| [5: service lifecycle](phase-5.md) | Native service, install/update/remove and rollback | Dedicated account, protected configuration and startup-failure rollback |
| [6: Ansible](phase-6.md) | Standard SSH plugin, file/module work and parallel execution | 36-task suite and four parallel workers; temporary workaround later removed |
| [Follow-up qualification](qualification.md) | New relay, ACL hardening, TCP forwarding and local-account passwords | Additional checks with explicit remaining limits |
| 7: compatibility | Windows versions, reboot and full Linux regression matrix | Incomplete; see remaining work below |
| 8: release preparation | English docs, local archive and verifiable signature workflow | Packaging tooling prepared; no signed release implied |
| 9: automated publishing | GitHub build/sign/draft-release workflow | Disabled template; requires the project's repository and explicit activation |

## Development boundaries

The initial upstream reference was `a402b6bcde47b0771f7731ca71285ab4557f2866`.
Existing code/history/licenses were preserved. Upstream workflows were retained
under `.github/workflows-disabled/`; local builds did not activate GitHub Actions.
Unix implementations remain selected through Go platform constraints.

Qualification used an isolated Windows 11 build 26300 AMD64 host and Debian WSL
as controller. Existing OpenSSH was used to administer the test bench, not as the
agent's SSH server. Temporary credentials, services, accounts and marked resources
were cleaned up as recorded. Device identity was preserved between phases.
Private hostnames, domains, inventories and secrets are excluded from these guides.

The early design allowed keys only and rejected all forwarding. Later work added
local-account passwords and local/dynamic TCP forwarding. Active Directory support
is outside this branch's scope.
The phase notes distinguish those historical decisions from the current feature set.

## Test organization

- `agent/**/*_test.go`: Go component tests, including Windows-specific native tests
  next to their implementation. Some start local SSH servers/processes and require
  a dedicated initialized account; they are not all pure unit tests.
- `tests/`: the separate platform integration-test module and its environment helpers.
- `tests/windows/`: PowerShell lifecycle/security probes and Ansible qualification
  against a deliberately prepared Windows host.
- The release workflow template runs static checks, compilation checks and selected
  isolated tests. It does not replace dedicated-account and real-relay qualification.

## Remaining work before a stable release

- Recheck toolchain/dependency Windows minima when upgrading them, and qualify each
  client/server OS in the [theoretical compatibility matrix](../README.md#windows-version-compatibility).
  API compatibility alone does not qualify Windows 10 or Server 2019/2025. Operation
  on Server 2022 Standard build 20348 is confirmed by the project maintainer;
  full feature and lifecycle qualification remains separate.
- Requalify reboot, network recovery and upgrade/rollback on disposable machines.
  The switch from delayed to immediate automatic start has not had a controlled
  full reboot requalification in the recorded cycle.
- Revisit Go SFTP large transfers through the upgraded relay and the full V1/V2 matrix.
- Run the repository's complete lint and meaningful Linux regression checks. An
  upstream heredoc child-cleanup failure was reproduced on the unchanged reference;
  any exclusion must remain explicit rather than becoming an assumed pass.
- Produce a signed candidate under the project's own GitHub OIDC identity, verify
  the downloaded ZIP, then qualify that exact artifact before publishing it.

Earlier phase binary hashes are retained in the corresponding notes for traceability.
They are not hashes of a current package and must not be copied into installation commands.
