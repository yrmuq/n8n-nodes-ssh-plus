# Lore

## Required Behavior

- Preserve `{ exitCode: 0, stdout, stderr }` output shape and throw `NodeOperationError` on non-zero command exit codes unless `continueOnFail` is enabled.
- Keep `options.includeStderrOnError` and `options.includeStdoutOnError` disabled by default; when enabled, pass both streams through `redactSecrets` and truncate tails before surfacing in errors.
- Never make top-level `properties` depend on nested `options.*` (`collection`) paths in `displayOptions`, because `n8n-workflow`'s `NodeHelpers.getNodeParameters` `onlySimpleTypes` pass skips `collection` properties and drops dependent top-level parameters (such as `secretMode`) on UI updates.
- Repository-specific exception to `github-core` §5.3: `deps` validates dependency updates with `npm run typecheck` and `npm test` without publishing `X.Y.Z` prereleases to npm, avoiding noisy devDependency releases on npmjs.com.
- Repository-specific exception to `github-core` §5.1 / §6.2: `dev` push builds produce and attach the self-contained `n8n-nodes-ssh-plus.tar.gz` bundle (plus `.sha256`) to the tagless `dev` draft release instead of desktop AppImage/Flatpak artifacts.

## External Compatibility Constraints

- Target `n8n-workflow` `>= 1.0.0` and `node-ssh` `^14.0.0` (Node.js runtime).
- `sshPlusPassword` credential slot uses `displayOptions.show` (`resource: ['command']`, `'options.enablePassword': [true]`), which `n8n-workflow`'s `getActiveCredentialTypes` evaluates with `onlySimpleTypes: false`; `sshPassword` and `sshPrivateKey` keep mutually exclusive `displayOptions.hide` on `authentication` to prevent credential-picker collisions in the n8n UI.
- Self-contained archive `n8n-nodes-ssh-plus.tar.gz` must be built with `--omit=dev --omit=optional` so `ssh2` stays pure JavaScript without native `.node` addons across Alpine/Debian n8n containers.
- npm Trusted Publishing (OIDC) in GitHub Actions requires `npm >= 11.5.1`, `id-token: write`, no `NODE_AUTH_TOKEN`/`NPM_TOKEN`, and matching `package.json` `repository.url`.
