# Code Map
- Node error codes are assigned in `nodes/SshWithSecretStdin/errors.ts` and documented in `docs/errors.md`.

- `nodes/SshWithSecretStdin/SshWithSecretStdin.node.ts` — Main `SSH+` (`sshPlus`) n8n node (`Resource: Command` with optional secret injection via `stdin`/`$SSH_SECRET`; `Resource: File` SFTP client).
- `nodes/SshWithSecretStdin/sshSecretHelpers.ts` — Secret validation, SHA-256 host key fingerprint parsing/verification, PEM formatting, timeout parsing, error/output secret redaction, and `node-ssh` connect config builder.
- `nodes/SshWithSecretStdin/sftpHelpers.ts` — SFTP file operations (`upload`, `download` stream, `list`, `delete`, `rename`, `createDirectory`) using `ssh2` `SFTPWrapper`.
- `credentials/SshStdinSecret.credentials.ts` — `SSH+ Password` (`sshPlusPassword`) n8n credential type holding masked single-line `value`.
- `test/helpers.test.ts` — Unit tests for helpers (`sshSecretHelpers.ts` and `sftpHelpers.ts`).
- `test/node-integration.test.ts` — Integration tests running the node against an in-process `ssh2` SSH + SFTP server, real `7z`/`7zz` (when present), and `n8n-workflow` `NodeHelpers` UI/credential resolution checks.
- `.github/scripts/package.sh` — Builds and loads the npm tarball and portable archive using the host `n8n-workflow`.
- `.github/workflows/ci.yml` and `dev-draft.yml` — Validate changes and publish tested dev bundles as a tagless draft.
- `.github/workflows/release.yml` and `.github/releases.json` — Build and publish stable packages and record version allocations.
- `.github/workflows/trivy.yml` and `trivy-scheduled.yml` — Verify dependencies and propose npm fixes from matched scan results.
- `.github/workflows/merge-updates.yml` and `sync.yml` — Integrate vetted dependency updates into `main` and synchronize `dev`.
