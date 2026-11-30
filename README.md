# @yrmuq/n8n-nodes-ssh-plus

An **n8n** community package providing the **SSH+** (`sshPlus`) node and **SSH+ Password** (`sshPlusPassword`) credential type.

A versatile SSH & SFTP node for n8n:
- **Resource: Command** (`Execute`) — executes commands on a remote SSH server without allocating a pseudo-terminal (no PTY). Works out of the box as a clean SSH node with no secret required; when **Options → Enable Password** is turned on, it securely injects a single-line secret from `SSH+ Password` via `stdin` (e.g. `7z a -p -mhe=on`, `docker login --password-stdin`, `sudo -S`) or exports it as `$SSH_SECRET` (e.g. `curl -u "$SSH_SECRET" ...`), while automatically redacting secrets from `stdout`, `stderr`, and error messages.
- **Resource: File** — full SFTP client (`Upload`, `Download`, `List`, `Delete`, `Rename / Move`, `Create Directory`) supporting n8n Binary Data streams and UTF-8 text uploads, atomic temp-file swaps, POSIX `chmod` permissions, recursive directory listing/deletion, and automatic parent directory creation (`mkdir -p`).

## Package Structure

- [credentials/SshStdinSecret.credentials.ts](./credentials/SshStdinSecret.credentials.ts) — **SSH+ Password** (`sshPlusPassword`) credential with a masked **Value** field.
- [nodes/SshWithSecretStdin/SshWithSecretStdin.node.ts](./nodes/SshWithSecretStdin/SshWithSecretStdin.node.ts) — **SSH+** (`sshPlus`) node implementation.
- [nodes/SshWithSecretStdin/sshSecretHelpers.ts](./nodes/SshWithSecretStdin/sshSecretHelpers.ts) — single-line secret validation, SHA-256 host key fingerprint parsing/verification, SSH connection config builder, timeout helpers, and secret redaction (`[REDACTED]`).
- [nodes/SshWithSecretStdin/sftpHelpers.ts](./nodes/SshWithSecretStdin/sftpHelpers.ts) — SFTP file operations built on `ssh2` / `node-ssh`.
- [examples/7z-setup.md](./examples/7z-setup.md) and [examples/7z-archive-workflow.example.json](./examples/7z-archive-workflow.example.json) — configuration guide and workflow template for `7z` encrypted archives.

## Node Parameters

- **Credential** — choose an existing `SSH Password` (`sshPassword`) or `SSH Private Key` (`sshPrivateKey`) credential.
- **Password** *(shown only when `Resource = Command` and `Options → Enable Password` is active)* — choose an `SSH+ Password` (`sshPlusPassword`) credential.
- **SSH Authentication** — `Password` or `Private Key`.
- **Resource** — `Command` or `File`.

### Resource: Command (`Operation: Execute`)

- **Pass Secret As** *(used when `Options → Enable Password` is active)*:
  - `Stdin` (default) — writes `Value + "\n"` directly to the command's `stdin` (`7z a -p`, `docker login --password-stdin`, `sudo -S`);
  - `Env Variable` — exports `Value` as `$SSH_SECRET` inside the remote shell (`curl -u "$SSH_SECRET" ...`).
- **Command** — multi-line command to execute on the remote server (supports n8n expressions).
- **Working Directory** — optional remote working directory (defaults to `/`).
- **Options**:
  - `Enable Password` — enables the `SSH+ Password` credential slot and injects the secret into the command;
  - `Include Stderr on Error` / `Include Stdout on Error` — separate opt-in toggles to append redacted (`[REDACTED]`) command output to error messages on non-zero exit codes (disabled by default);
  - `Command Timeout (Seconds)` — maximum execution time for the command (`0` disables timeout);
  - `Connection Timeout (Seconds)` — SSH handshake timeout (`readyTimeout`, `0` uses `ssh2` default);
  - `Host Key Fingerprint` — optional expected `SHA-256` host key fingerprint (`SHA256:<base64>` from `ssh-keygen -l -E sha256` or 64 hex chars). Leave empty to skip verification.

### Resource: File (SFTP)

Operations:
- **Upload** — upload from n8n Binary Data (`Input Binary Field`) or plain text (`File Content`). Options: `File Name`, `Overwrite`, `Create Intermediate Directories`, `Atomic Upload`, `File Mode (Permissions)`.
- **Download** — stream a remote file into n8n Binary Data (`Put Output File in Field`). Option: `File Name`.
- **List** — list directory entries. Options: `Recursive`, `Follow Symlinks`.
- **Delete** — remove a file or directory. Option: `Recursive` (for non-empty directories).
- **Rename / Move** — rename or move a file/directory (`Old Path` → `New Path`). Option: `Overwrite`.
- **Create Directory** — create a directory on the remote server. Options: `Create Intermediate Directories`, `File Mode (Permissions)`.
- Common SFTP options: `Operation Timeout (Seconds)`, `Connection Timeout (Seconds)`, `Host Key Fingerprint`.

## Security Model

- When `Enable Password` is off (or in `File` / SFTP mode), `SSH+ Password` is neither displayed nor requested.
- When `Enable Password` is enabled, the secret is read only inside `execute()` from `sshPlusPassword` and validated before connecting (must be a single non-empty line with no `\r`, `\n`, Unicode line separators, or `\0`).
- When **Host Key Fingerprint** is set, the server's wire-format host key is verified against its SHA-256 digest using `timingSafeEqual`.
- Commands run without a PTY. Secrets (including base64 encodings and password suffixes after `:` in `user:pass` values) as well as PEM private key blocks are replaced with `[REDACTED]` / `[REDACTED_KEY]` across `stdout`, `stderr`, and error messages.
- Both SFTP channels and SSH sessions are always closed in `finally`.

## Installation in n8n

### Option 1: Install via n8n UI (Recommended)

1. Open **Settings → Community Nodes → Install** in n8n.
2. Enter the package name:
   ```text
   @yrmuq/n8n-nodes-ssh-plus
   ```
3. Acknowledge the risk notice and click **Install**.

### Option 2: Build or Extract the Self-Contained Bundle

```bash
npm install
npm run build
npm pack
```

Or extract the pre-bundled self-contained tarball from `app/` directly into your mounted n8n `nodes/node_modules` directory (no `npm` required on the host):

```bash
mkdir -p /path/to/n8n-data/nodes/node_modules
tar -xzf app/n8n-nodes-ssh-plus.tar.gz -C /path/to/n8n-data/nodes/node_modules
```

Then restart your n8n container.

## Running Tests

```bash
npm test
```
