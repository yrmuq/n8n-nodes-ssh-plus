## Required Behavior

- Keep development package, node and custom credential names separate from stable names. Test drafts in an isolated n8n instance.
- Preserve `{ exitCode: 0, stdout, stderr }` output shape and throw `NodeOperationError` on non-zero command exit codes unless `continueOnFail` is enabled so existing error branches keep working.
- Keep `options.includeStderrOnError` and `options.includeStdoutOnError` disabled by default; when enabled, pass both streams through `redactSecrets` (covering `sshPlusPassword`, `password`, and `passphrase` raw/base64/URL-encoded variants) and truncate tails to avoid exposing remote secrets in execution logs.
- Reuse the SSH/SFTP connection across items within a single `execute()` run only when the resolved connection settings, host key and timeout match, closing all handles in `finally` or on fatal/transport errors to avoid leaking sessions.
- Never remove the destination to retry a failed replacement. Preserve ordinary permission bits on overwrite and limit new files to the owner by default.
- Check the canonical directory before recursive removal. Never follow a final link or remove the working directory or an ancestor.
- Keep runtime defaults consistent with the UI for workflows that omit options (`commandTimeout: 60`, `operationTimeout: 60`, `connectionTimeout: 20`). SFTP uploads default to `atomic: true`, and `recursive` defaults to `false`.
- Never make top-level `properties` depend on nested `options.*` (`collection`) paths in `displayOptions`, because `n8n-workflow`'s `NodeHelpers.getNodeParameters` `onlySimpleTypes` pass skips `collection` properties and drops dependent top-level parameters (such as `resource`) on UI updates.

- Stop collecting command output above 16 MiB combined. Request termination on cancellation or timeout. A remote server can ignore this request.

## External Compatibility Constraints

- Use the host’s `n8n-workflow` (`>= 2.50.16`) to avoid loading a second copy of n8n types and runtime classes.
- `sshPlusPassword` credential slot uses `displayOptions.show` (`resource: ['command']`, `'options.enablePassword': [true]`), which `n8n-workflow`'s `getActiveCredentialTypes` evaluates with `onlySimpleTypes: false`; `sshPassword` and `sshPrivateKey` keep mutually exclusive `displayOptions.hide` on `authentication` to prevent credential-picker collisions in the n8n UI.
- The self-contained archive must be built with `--omit=dev --omit=optional --ignore-scripts` from the npm lockfile so `ssh2` stays pure JavaScript without native `.node` addons across Alpine/Debian n8n containers.
- Keep the npm Trusted Publisher bound to the repository’s `release.yml`. Changing its path requires updating the publisher registration on npm before publication.
