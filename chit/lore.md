# Lore

## Required Behavior

- Preserve `{ exitCode: 0, stdout, stderr }` output shape and throw `NodeOperationError` on non-zero command exit codes unless `continueOnFail` is enabled.
- Keep `options.includeStderrOnError` and `options.includeStdoutOnError` disabled by default; when enabled, pass both streams through `redactSecrets` (covering `sshPlusPassword`, `password`, and `passphrase` raw/base64/URL-encoded variants) and truncate tails before surfacing in errors.
- Reuse the SSH/SFTP connection across items within a single `execute()` run when connection key (`hostKeyFingerprint`, `connectionTimeout`) matches, closing all handles in `finally` or on fatal/transport errors.
- Default timeouts match the UI defaults (`commandTimeout: 60`, `operationTimeout: 60`, `connectionTimeout: 20`), SFTP uploads default to `atomic: true`, and `recursive` defaults to `false`.
- Never make top-level `properties` depend on nested `options.*` (`collection`) paths in `displayOptions`, because `n8n-workflow`'s `NodeHelpers.getNodeParameters` `onlySimpleTypes` pass skips `collection` properties and drops dependent top-level parameters (such as `secretMode`) on UI updates.

## External Compatibility Constraints

- Target `n8n-workflow` `>= 1.0.0` and `node-ssh` `^14.0.0` (Node.js runtime).
- `sshPlusPassword` credential slot uses `displayOptions.show` (`resource: ['command']`, `'options.enablePassword': [true]`), which `n8n-workflow`'s `getActiveCredentialTypes` evaluates with `onlySimpleTypes: false`; `sshPassword` and `sshPrivateKey` keep mutually exclusive `displayOptions.hide` on `authentication` to prevent credential-picker collisions in the n8n UI.
- Self-contained archive `n8n-nodes-ssh-plus.tar.gz` must be built with `--omit=dev --omit=optional --ignore-scripts` from the npm lockfile so `ssh2` stays pure JavaScript without native `.node` addons across Alpine/Debian n8n containers.
- Keep the npm Trusted Publisher bound to the repository’s `release.yml`. Changing its path requires updating the publisher registration on npm before publication.
