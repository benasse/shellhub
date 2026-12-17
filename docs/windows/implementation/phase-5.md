# Phase 5: native service and lifecycle

Recorded on December 12, 2026, on an isolated Windows 11 build 26300 installation
with ShellHub v0.25.1/V2. Current commands live in the [lifecycle guide](../installation.md).

The same executable hosted the service using `golang.org/x/sys/windows/svc`.
Installation added a managed dedicated administrator account, generated its secret
in memory, granted service logon and initialized its profile. A manifest tied the
account SID, paths and service to the managed installation. Service configuration
was isolated from inherited environment settings. File rotation, Application event
logging, recovery and conservative removal were implemented.

The updater staged a verified binary, disabled recovery temporarily and restored
the old binary if candidate startup failed. Device key/identity, account and
configuration stayed unchanged. Removal preserved data; no recursive purge was added.

## Recorded verification

- Twenty-four native tests passed: seventeen authentication/configuration, four
  entry-point and three service/logging tests.
- Real SCM account/profile/elevation, filesystem permissions, event logging and
  recovery intervals of 5/15/60 seconds were checked.
- Idempotent reinstall preserved PID/SID; invalid checksums and unmanaged resources
  were refused. Update, rollback after intentional startup failure, simulated agent
  crash/recovery, conservative uninstall and reinstall were exercised.
- Real sessions covered Unicode, stdin, terminal resizing/interrupts, four simultaneous
  connections and a 1 MiB SFTP/SCP SHA256 round trip. Targeted Linux and Windows static
  checks passed with the recorded upstream heredoc exclusion.
- Temporary service/account/event-source resources were removed. Identity, profiles
  and bench data were retained. No Windows Update or full profile/data wipe ran.

The original delayed automatic start was changed to immediate automatic start on
December 13 after an observed delayed-start problem. A manual start restored the
tunnel, and the changed SCM configuration was checked. A controlled full reboot
qualification of the corrected configuration remains outstanding.

Prototype `1.0.0-phase5`, SHA256:
`0a243eed39656b9492e86a4418f255da5697836667610e6ea4d15a33d6392b0a`.

Continue with [phase 6](phase-6.md).
