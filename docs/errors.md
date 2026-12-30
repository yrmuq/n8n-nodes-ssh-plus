# Error codes

| Code | Meaning / Cause |
| --- | --- |
| `SSH-001` | The optional injected secret is empty. |
| `SSH-002` | The injected secret contains a prohibited newline or NUL. |
| `SSH-003` | The SSH host key fingerprint is absent. |
| `SSH-004` | The fingerprint declares an unsupported format. |
| `SSH-005` | The fingerprint cannot be decoded as a SHA-256 digest. |
| `SSH-006` | The configured timeout is negative or invalid. |
| `SSH-007` | The configured timeout exceeds the supported range. |
| `SSH-008` | An SFTP operation exceeded its timeout. |
| `SSH-009` | The SSH credential host is empty. |
| `SSH-010` | The SSH credential username is empty. |
| `SSH-011` | The SSH credential port is outside the TCP port range. |
| `SSH-012` | The SSH password credential is malformed. |
| `SSH-013` | The SSH private key credential is empty. |
| `SSH-014` | The configured SSH authentication method is unsupported. |
| `SSH-015` | The configured resource is unsupported. |
| `SSH-016` | The configured command operation is unsupported. |
| `SSH-017` | The command is empty. |
| `SSH-018` | The configured secret delivery method is unsupported. |
| `SSH-019` | The configured file operation is unsupported. |
| `SSH-020` | A required remote path is empty. |
| `SSH-021` | The file mode is invalid or is outside the supported permission range. |
| `SSH-022` | The upload target is a directory path and the file name is missing. |
| `SSH-023` | A path that must be a directory is already occupied by another entry. |
| `SSH-024` | The requested upload destination resolves to a directory. |
| `SSH-025` | The upload destination exists and overwriting is disabled. |
| `SSH-026` | The requested remote path does not exist. |
| `SSH-027` | The remote root cannot be deleted. |
| `SSH-028` | The rename destination exists and overwriting is disabled. |
| `SSH-029` | The download output field name is empty. |
| `SSH-030` | The requested download path is a directory. |
| `SSH-031` | The remote command returned a nonzero exit status. |
| `SSH-032` | The remote command was terminated by a signal. |
| `SSH-033` | The server host key did not match the configured fingerprint. |
| `SSH-034` | n8n could not read the SSH connection credential. |
| `SSH-035` | n8n could not read the optional SSH+ Password credential. |
| `SSH-036` | The SSH connection, handshake, or authentication failed. |
| `SSH-037` | The remote command could not be executed. |
| `SSH-038` | The SFTP channel could not be opened. |
| `SSH-039` | An SFTP operation failed. |
| `SSH-040` | An n8n input, expression, or output operation failed. |
| `SSH-041` | The server rejected a rename with an existing destination. |
| `SSH-042` | A direct upload would follow a symbolic link. |
| `SSH-043` | The server did not confirm the requested file permissions. |
| `SSH-044` | The server could not confirm the canonical directory path. |
| `SSH-045` | Recursive deletion could affect the working directory or a parent path. |
| `SSH-046` | A directory path changed during recursive deletion. |
| `SSH-047` | A directory entry returned by the server has an invalid name. |
| `SSH-048` | The combined standard output and error streams exceeded 16 MiB. |
| `SSH-049` | The remote command exceeded its timeout. |
| `SSH-050` | The channel closed without an exit status or signal. |
| `SSH-051` | n8n cancelled the execution. |
