# Code Map

- `nodes/identity.ts` — separate node and credential names for development packages installed with the `-dev` suffix.
- `nodes/SshWithSecretStdin/sshWithSecretStdin.svg` — canvas and picker icon. n8n controls the square slot size.
- `nodes/SshWithSecretStdin/errors.ts` — carries and formats the codes assigned by the node and helpers. See `docs/errors.md` for their meanings.
- `nodes/SshWithSecretStdin/SshWithSecretStdin.node.ts` — Main `SSH+` (`sshPlus`) n8n node (`Resource: Command` with optional secret injection via `stdin`/`$SSH_SECRET`; `Resource: File` SFTP client).
- `nodes/SshWithSecretStdin/sshSecretHelpers.ts` — Secret validation, SHA-256 host key fingerprint parsing/verification, PEM formatting, timeout parsing, error/output secret redaction, and `node-ssh` connect config builder.
- `nodes/SshWithSecretStdin/sftpHelpers.ts` — SFTP file operations (`upload`, `download` stream, `list`, `delete`, `rename`, `createDirectory`) using `ssh2` `SFTPWrapper`.
- `credentials/SshStdinSecret.credentials.ts` — `SSH+ Password` (`sshPlusPassword`) n8n credential type holding masked single-line `value`.
- `test/helpers.test.ts` — Unit tests for helpers (`sshSecretHelpers.ts` and `sftpHelpers.ts`).
- `test/node-integration.test.ts` — Integration tests running the node against an in-process `ssh2` SSH + SFTP server, real `7z`/`7zz` (when present), and `n8n-workflow` `NodeHelpers` UI/credential resolution checks.
- `.github/project.yml` — Shared CI library profile, inputs, version targets, and build/check commands.
- The shared `ci/n8n/package.sh` builds and checks both packages against the host library with only the declared dependencies.
- `.github/workflows/` — gated pull requests, development builds, releases, recovery and sync. The optional candidate in `trivy.yml` verifies an exact merge against a successful pre-merge scan. The registered `release.yml` uses protected version promotion before npm. Recovery takes the original run ID.
- `examples/` — importable encrypted 7-Zip backup workflow and setup guide.
