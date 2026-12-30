<div align="center">
  <img src="assets/logo.webp" alt="SSH+" width="96">

  <h1>SSH+</h1>

  [![npm](https://img.shields.io/npm/v/@yrmuq/n8n-nodes-ssh-plus)](https://www.npmjs.com/package/@yrmuq/n8n-nodes-ssh-plus)
  [![CI](https://github.com/yrmuq/n8n-nodes-ssh-plus/actions/workflows/check.yml/badge.svg)](https://github.com/yrmuq/n8n-nodes-ssh-plus/actions/workflows/check.yml)
</div>

---

> [!NOTE]
> Before updating, check workflows that rely on replacing existing files, changing permissions on existing folders, or returning more than 16 MiB of command output. See Configuration below.

---

SSH+ is a community node for n8n. It runs commands and performs SFTP file operations using `node-ssh` and `ssh2`. Commands can consume a stored secret through standard input or an environment variable, with redaction applied to the returned output.

<p align="center">
  <img src="assets/screenshot.webp" alt="screenshot" width="59%">
</p>

---

## Features

- Run non-interactive SSH commands using an existing password or private-key credential.
- Inject an optional single-line secret through standard input or `$SSH_SECRET`.
- Upload, download, list, rename, delete, and create directories through SFTP, with support for n8n binary streams, atomic uploads, and POSIX file modes.
- Verify a server's host key against an optional SHA-256 fingerprint.

---

<details>
<summary><h2>Configuration</h2></summary>

| Input | Action |
| --- | --- |
| `SSH Authentication` | Select an n8n `SSH Password` or `SSH Private Key` credential. |
| `Resource` | Select `Command` or `File`. |
| `Command` and `Working Directory` | Specify the remote command and optional working directory. Commands run without a PTY. |
| `Enable Password` and `Pass Secret As` | Select an `SSH+ Password` credential and send it via `Stdin` or `Env Variable`. |
| `Include Stderr on Error` / `Include Stdout on Error` | Include redacted excerpts in command errors. Both are off by default. |
| `File` operation | Select `Upload`, `Download`, `List`, `Delete`, `Rename / Move`, or `Create Directory`. |
| `Host Key Fingerprint` | Provide the OpenSSH `SHA256:<base64>` digest or 64 hexadecimal characters to verify the server's host key. |
| Timeouts | Configure the SSH handshake, command, or SFTP operation timeout in seconds. |

Command output is limited to 16 MiB across both streams. Leading and trailing whitespace is trimmed after masking. Values shorter than four characters are masked as separate words. Cancellation stops new operations and requests termination of the running command. The server may continue running it.

New files are private by default. Replacement keeps the ordinary permission bits unless you specify a mode. Atomic replacement creates a new file and may change its owner, group, or extra access rules. Atomic replacement fails if the server refuses a safe rename. Direct uploads can leave incomplete files on failure. Creating a folder that already exists with automatic parent creation enabled returns `created: false` and leaves its access unchanged. Recursive deletion refuses the working directory and its parents. A final symbolic link is removed without following it.

See the [encrypted 7-Zip workflow example](examples/7z-setup.md) for a command that reads its secret from standard input.

</details>

---

## Installation & Usage

Use Node.js 22 or later with an n8n installation that provides `n8n-workflow` 2.50.16 or later. Test development archives in a separate n8n instance. Drafts install under `@yrmuq/n8n-nodes-ssh-plus-dev` and use separate `SSH+ dev` and `SSH+ Password dev` entries.

### Release Scheme

Manual releases use `major`, `minor`, or fixes-only `patch` bumps after security checks. Automated dependency and security patches run weekly when qualifying changes are available on `main`. See the [latest stable release](https://github.com/yrmuq/n8n-nodes-ssh-plus/releases/latest) or [release history](https://github.com/yrmuq/n8n-nodes-ssh-plus/releases).

### Install from npm

In n8n, open **Settings → Community Nodes → Install**, enter `@yrmuq/n8n-nodes-ssh-plus`, and select **Install**. Use **Community Nodes** to update an existing npm installation.

### Install the portable archive

Download `n8n-nodes-ssh-plus.tar.gz` from the [latest stable release](https://github.com/yrmuq/n8n-nodes-ssh-plus/releases/latest). Verify the archive against the checksums attached to the release, then extract it into your n8n `nodes/node_modules` directory and restart n8n. Repeat with the newer stable archive to update a manual installation.

---

## License & Attribution

This package is distributed under the [MIT License](LICENSE).

| Component | Upstream | License | Integration Details |
| --- | --- | --- | --- |
| `node-ssh` | [steelbrain/node-ssh](https://github.com/steelbrain/node-ssh) | `MIT` | SSH client and command execution, included in the portable archive. |
| `ssh2` | [mscdex/ssh2](https://github.com/mscdex/ssh2) | `MIT` | SSH transport and SFTP, included in pure JavaScript in the portable archive. |
