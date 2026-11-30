# Code Map

- `nodes/SshWithSecretStdin/SshWithSecretStdin.node.ts` — Main `SSH+` (`sshPlus`) n8n node (`Resource: Command` with optional secret injection via `stdin`/`$SSH_SECRET`; `Resource: File` SFTP client).
- `nodes/SshWithSecretStdin/sshSecretHelpers.ts` — Secret validation, SHA-256 host key fingerprint parsing/verification, PEM formatting, timeout parsing, error/output secret redaction, and `node-ssh` connect config builder.
- `nodes/SshWithSecretStdin/sftpHelpers.ts` — SFTP file operations (`upload`, `download` stream, `list`, `delete`, `rename`, `createDirectory`) using `ssh2` `SFTPWrapper`.
- `credentials/SshStdinSecret.credentials.ts` — `SSH+ Password` (`sshPlusPassword`) n8n credential type holding masked single-line `value`.
- `test/helpers.test.ts` — Unit tests for helpers (`sshSecretHelpers.ts` and `sftpHelpers.ts`).
- `test/node-integration.test.ts` — Integration tests running the node against an in-process `ssh2` SSH + SFTP server, real `7z`/`7zz` (when present), and `n8n-workflow` `NodeHelpers` UI/credential resolution checks.
- `.github/scripts/build-bundle.sh` — Builds pure-JS self-contained `n8n-nodes-ssh-plus.tar.gz` and `.sha256`.
- `.github/workflows/ci.yml` — Typecheck, unit/integration test suite, and `dev` draft release updates.
- `.github/workflows/deps.yml` — `main` -> `deps` sync and Dependabot auto-merge into `deps`.
- `.github/workflows/release.yml` — `dev` -> `main` stable `vX.Y.0` bump, OIDC `--provenance` npm publish, GitHub Release creation, and back-merge into `dev`.
