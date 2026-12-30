import { NodeFailure } from './errors';
import { createHash, timingSafeEqual } from 'node:crypto';
import type { Config, NodeSSH, SSHExecCommandOptions } from 'node-ssh';

const SHA256_BYTES = 32;
const MAX_TIMEOUT_MS = 2 ** 31 - 1;
const MAX_OUTPUT_BYTES = 16 * 1024 * 1024;
const DEFAULT_ERROR_OUTPUT_MAX_CHARS = 4000;
const DISALLOWED_SECRET_CHARS_RE = /[\r\n\u0085\u2028\u2029\0]/;
const PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g;
const PEM_BODY_LINE_LENGTH = 64;

/**
 * Validates that the stdin secret is a single non-empty line with no embedded
 * line breaks or NUL bytes. Never includes the secret value in error messages.
 */
export function validateStdinSecret(rawValue: unknown): string {
	if (typeof rawValue !== 'string' || rawValue.length === 0 || rawValue.trim().length === 0) {
		throw new NodeFailure('SSH-001', 'SSH+ Password "Value" must be a non-empty single line.');
	}
	if (DISALLOWED_SECRET_CHARS_RE.test(rawValue)) {
		throw new NodeFailure(
			'SSH-002',
			'SSH+ Password "Value" must be a single line and must not contain newline or NUL characters.',
		);
	}
	return rawValue;
}

/**
 * Parses an expected SHA-256 SSH host key fingerprint (OpenSSH `SHA256:<base64>`
 * or 64-character hex with optional colons) into a 32-byte digest buffer.
 */
export function parseSha256Fingerprint(rawFingerprint: unknown): Buffer {
	if (typeof rawFingerprint !== 'string') {
		throw new NodeFailure('SSH-003', 'Host Key Fingerprint is required.');
	}

	const trimmed = rawFingerprint.trim();
	if (trimmed.length === 0) {
		throw new NodeFailure('SSH-003', 'Host Key Fingerprint is required.');
	}

	const prefixMatch = trimmed.match(/^([a-zA-Z0-9_-]+):(.*)$/);
	let body = trimmed;
	if (prefixMatch) {
		const algorithm = prefixMatch[1].toLowerCase();
		if (algorithm === 'sha256') {
			body = prefixMatch[2].trim();
		} else if (!/^[0-9a-fA-F]{2}$/.test(prefixMatch[1])) {
			throw new NodeFailure(
				'SSH-004',
				'Unsupported Host Key Fingerprint format. Expected a SHA-256 fingerprint (e.g. "SHA256:...").',
			);
		}
	}

	const compactHex = body.replace(/:/g, '');
	if (/^[0-9a-fA-F]{64}$/.test(compactHex)) {
		return Buffer.from(compactHex, 'hex');
	}

	if (/^[A-Za-z0-9+/]{43}=?$/.test(body)) {
		const unpadded = body.replace(/=+$/, '');
		const decoded = Buffer.from(`${unpadded}=`, 'base64');
		if (
			decoded.length === SHA256_BYTES &&
			decoded.toString('base64').replace(/=+$/, '') === unpadded
		) {
			return decoded;
		}
	}

	throw new NodeFailure(
		'SSH-005',
		'Invalid Host Key Fingerprint. Provide a valid SHA-256 fingerprint (OpenSSH "SHA256:<base64>" or 64 hex characters).',
	);
}

/**
 * Parses an optional SHA-256 SSH host key fingerprint. Returns `undefined` when
 * omitted or blank; throws if a non-empty value is malformed.
 */
export function parseOptionalSha256Fingerprint(rawFingerprint: unknown): Buffer | undefined {
	if (rawFingerprint === undefined || rawFingerprint === null) {
		return undefined;
	}
	if (typeof rawFingerprint === 'string' && rawFingerprint.trim().length === 0) {
		return undefined;
	}
	return parseSha256Fingerprint(rawFingerprint);
}

/**
 * Verifies a raw wire-format SSH host public key against an expected 32-byte
 * SHA-256 digest using constant-time comparison.
 */
export function verifyHostKeySha256(hostKey: unknown, expectedDigest: Buffer): boolean {
	if (!Buffer.isBuffer(hostKey) || expectedDigest.length !== SHA256_BYTES) {
		return false;
	}
	const actualDigest = createHash('sha256').update(hostKey).digest();
	return timingSafeEqual(actualDigest, expectedDigest);
}

/**
 * Formats a compact single-line PEM/OpenSSH private key block pasted into a
 * credential field while leaving multi-line keys unchanged.
 */
export function formatPemBlock(pem: string): string {
	if (!pem || /\n/.test(pem) || !pem.includes('-----BEGIN ')) {
		return pem;
	}

	const normalizedInput = pem.replace(/\\r\\n|\\n|\\r/g, '\n').trim();
	if ((normalizedInput.match(/-----BEGIN /g) ?? []).length !== 1) {
		return pem;
	}

	const pemMatch = normalizedInput.match(
		/^-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----([\s\S]*?)-----END \1-----$/,
	);
	if (!pemMatch) {
		return pem;
	}

	const [, label, body] = pemMatch;
	const normalizedBody = body.trim();
	const formattedBody = /\s/.test(normalizedBody)
		? normalizedBody
				.replace(/:\s+/g, ':')
				.replace(/\s+/g, '\n')
				.replace(
					/^(?:(?:Proc-Type|DEK-Info):\S+\n)+/,
					(headers) => `${headers.replace(/^(Proc-Type|DEK-Info):/gm, '$1: ')}\n`,
				)
		: (normalizedBody.match(new RegExp(`.{1,${PEM_BODY_LINE_LENGTH}}`, 'g')) ?? []).join('\n');

	return `-----BEGIN ${label}-----\n${formattedBody}\n-----END ${label}-----`;
}

export interface RemoteCommandErrorDetails {
	stdout?: string;
	stderr?: string;
	includeStdout?: boolean;
	includeStderr?: boolean;
	secrets?: readonly string[];
	maxChars?: number;
}

function truncateErrorOutput(text: string, maxChars: number): string {
	if (text.length <= maxChars) {
		return text;
	}
	return `...[truncated ${text.length - maxChars} chars]...\n${text.slice(-maxChars)}`;
}

/**
 * Parses an optional timeout in seconds (`0` or blank means no timeout) into
 * milliseconds suitable for Node timers and `node-ssh` / `ssh2`.
 */
export function parseOptionalTimeoutSeconds(rawValue: unknown, fieldLabel: string): number | undefined {
	if (rawValue === undefined || rawValue === null || rawValue === '') {
		return undefined;
	}
	const seconds = typeof rawValue === 'number' ? rawValue : Number(rawValue);
	if (!Number.isFinite(seconds) || seconds < 0) {
		throw new NodeFailure('SSH-006', `${fieldLabel} must be a non-negative number of seconds.`);
	}
	if (seconds === 0) {
		return undefined;
	}
	const ms = Math.round(seconds * 1000);
	if (ms < 1) {
		return 1;
	}
	if (ms > MAX_TIMEOUT_MS) {
		throw new NodeFailure('SSH-007', `${fieldLabel} exceeds maximum supported timeout.`);
	}
	return ms;
}

/**
 * Races an async operation against an optional timeout in milliseconds,
 * invoking `onTimeout` to clean up underlying handles if the deadline expires.
 */
export async function withOperationTimeout<T>(
	promise: Promise<T>,
	timeoutMs: number | undefined,
	onTimeout: () => void,
	operationLabel: string,
	signal?: AbortSignal,
): Promise<T> {
	if (timeoutMs === undefined && !signal) {
		return promise;
	}

	let timer: ReturnType<typeof setTimeout> | undefined;
	let onAbort: (() => void) | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<never>((_resolve, reject) => {
				if (signal) {
					onAbort = () => reject(new NodeFailure('SSH-051', 'Execution cancelled.'));
					if (signal.aborted) return onAbort();
					signal.addEventListener('abort', onAbort, { once: true });
				}
				if (timeoutMs === undefined) return;
				timer = setTimeout(() => {
					try {
						onTimeout();
					} finally {
						reject(new NodeFailure('SSH-008', `${operationLabel} timed out after ${timeoutMs}ms.`));
					}
				}, timeoutMs);
			}),
		]);
	} finally {
		if (onAbort) signal?.removeEventListener('abort', onAbort);
		if (timer !== undefined) {
			clearTimeout(timer);
		}
	}
}

/**
 * Builds a sanitized error message for a failed remote command exit status or
 * abrupt channel/connection termination, optionally appending redacted stderr/stdout.
 */
export function buildRemoteCommandErrorMessage(
	code: number | null,
	signal: string | null,
	details?: RemoteCommandErrorDetails,
): string {
	let baseMessage: string;
	if (code === null) {
		if (signal) {
			baseMessage = `Remote SSH command terminated by signal ${signal}.`;
		} else {
			baseMessage = 'Remote SSH command failed: connection closed before receiving an exit status.';
		}
	} else {
		baseMessage = `Remote SSH command failed with exit code ${code}.`;
	}

	if (!details) {
		return baseMessage;
	}

	const secrets = details.secrets ?? [];
	const maxChars = details.maxChars ?? DEFAULT_ERROR_OUTPUT_MAX_CHARS;
	const sections: string[] = [baseMessage];

	if (details.includeStderr && typeof details.stderr === 'string' && details.stderr.length > 0) {
		const safeStderr = redactSecrets(details.stderr, secrets).trim();
		if (safeStderr) {
			sections.push(`stderr:\n${truncateErrorOutput(safeStderr, maxChars)}`);
		}
	}

	if (details.includeStdout && typeof details.stdout === 'string' && details.stdout.length > 0) {
		const safeStdout = redactSecrets(details.stdout, secrets).trim();
		if (safeStdout) {
			sections.push(`stdout:\n${truncateErrorOutput(safeStdout, maxChars)}`);
		}
	}

	return sections.join('\n');
}

export type SecretDeliveryMode = 'stdin' | 'env';

export async function executeBoundedCommand(
	ssh: NodeSSH,
	command: string,
	options: SSHExecCommandOptions,
) {
	const stdout: Buffer[] = [];
	const stderr: Buffer[] = [];
	const outputLimit = new AbortController();
	let bytes = 0;
	const collect = (target: Buffer[]) => (chunk: Buffer) => {
		bytes += chunk.length;
		if (bytes > MAX_OUTPUT_BYTES) {
			const error = new NodeFailure('SSH-048', 'Remote command output exceeded 16 MiB.');
			outputLimit.abort(error);
			throw error;
		}
		target.push(chunk);
	};
	try {
		const result = await ssh.execCommand(command, {
			...options,
			signal: options.signal ? AbortSignal.any([options.signal, outputLimit.signal]) : outputLimit.signal,
			noBuffer: true,
			onStdout: collect(stdout),
			onStderr: collect(stderr),
		});
		return {
			...result,
			stdout: Buffer.concat(stdout).toString('utf8'),
			stderr: Buffer.concat(stderr).toString('utf8'),
		};
	} catch (error) {
		if ((error as { code?: string })?.code === 'ETIMEDOUT') {
			throw new NodeFailure('SSH-049', 'Remote command timed out.');
		}
		throw error;
	}
}

/**
 * Wraps the user command so the single-line secret sent over stdin is either
 * fed directly to the command (`stdin`) or exported as `$SSH_SECRET` (`env`).
 */
export function buildRemoteCommand(command: string, mode: SecretDeliveryMode): string {
	if (mode === 'stdin') {
		return command;
	}
	return `IFS= read -r SSH_SECRET && export SSH_SECRET || exit 1\n${command}`;
}

/**
 * Collects unique non-empty secret strings (plus base64 and `user:pass` password
 * suffix variants for the stdin secret) sorted longest-first for safe redaction.
 */
function addEncodedVariants(expanded: Set<string>, value: string): void {
	if (!value) {
		return;
	}
	expanded.add(value);
	expanded.add(Buffer.from(value, 'utf8').toString('base64'));
	expanded.add(encodeURIComponent(value));
	expanded.add(new URLSearchParams({ v: value }).toString().slice(2));
}

export function expandSecretsForRedaction(
	stdinSecret: unknown,
	sshCredentials: Record<string, unknown>,
): string[] {
	const rawCandidates = [
		stdinSecret,
		sshCredentials.password,
		sshCredentials.privateKey,
		sshCredentials.passphrase,
	];
	const expanded = new Set<string>();

	for (const candidate of rawCandidates) {
		if (typeof candidate !== 'string' || candidate.length === 0) {
			continue;
		}
		expanded.add(candidate);
	}

	for (const expandable of [stdinSecret, sshCredentials.password, sshCredentials.passphrase]) {
		if (typeof expandable !== 'string') {
			continue;
		}
		addEncodedVariants(expanded, expandable);
		const colonIdx = expandable.indexOf(':');
		if (colonIdx !== -1) {
			addEncodedVariants(expanded, expandable.slice(colonIdx + 1));
		}
	}

	return Array.from(expanded).sort((a, b) => b.length - a.length);
}

/**
 * Replaces PEM blocks and secret strings inside arbitrary output or error text
 * with `[REDACTED]` / `[REDACTED_KEY]`.
 */
export function redactSecrets(text: string, secrets: readonly string[]): string {
	let result = text.replace(PEM_BLOCK_RE, '[REDACTED_KEY]');
	const orderedSecrets = [...secrets].sort((a, b) => b.length - a.length);

	for (const secret of orderedSecrets) {
		if (!secret) continue;
		if (secret.length >= 4) {
			result = result.split(secret).join('[REDACTED]');
		} else {
			const literal = secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
			const boundary = '[\\p{L}\\p{N}_]';
			result = result.replace(new RegExp('(?<!' + boundary + ')' + literal + '(?!' + boundary + ')', 'gu'), '[REDACTED]');
		}
	}

	return result;
}

/**
 * Strips any secret values or PEM material from an arbitrary error before
 * surfacing it to n8n execution output or logs.
 */
export function sanitizeErrorMessage(
	error: unknown,
	secrets: readonly string[],
	hostKeyMismatch: boolean,
): string {
	if (hostKeyMismatch) {
		return 'SSH host key verification failed: server host key does not match Host Key Fingerprint.';
	}

	const raw = error instanceof Error ? error.message : String(error ?? '');
	const redacted = redactSecrets(raw, secrets).replace(/\r\n?/g, '\n').trim();
	return redacted || 'SSH command execution failed.';
}

export interface SshCredentialInput {
	authentication: 'password' | 'privateKey';
	credentials: Record<string, unknown>;
	expectedHostDigest?: Buffer;
	readyTimeoutMs?: number;
	onHostKeyMismatch: () => void;
}

/**
 * Validates SSH credentials and produces a `node-ssh` connection config with
 * optional SHA-256 server host key verification and connection timeout.
 */
export function buildSshConnectConfig(input: SshCredentialInput): Config {
	const { authentication, credentials, expectedHostDigest, readyTimeoutMs, onHostKeyMismatch } =
		input;

	const host = typeof credentials.host === 'string' ? credentials.host.trim() : '';
	if (!host) {
		throw new NodeFailure('SSH-009', 'SSH credential "Host" must not be empty.');
	}

	const username = typeof credentials.username === 'string' ? credentials.username : '';
	if (!username) {
		throw new NodeFailure('SSH-010', 'SSH credential "Username" must not be empty.');
	}

	const rawPort = credentials.port ?? 22;
	const port = typeof rawPort === 'number' ? rawPort : Number(rawPort);
	if (!Number.isInteger(port) || port < 1 || port > 65535) {
		throw new NodeFailure('SSH-011', 'SSH credential "Port" must be a valid TCP port (1-65535).');
	}

	const baseConfig: Config = {
		host,
		port,
		username,
		...(readyTimeoutMs !== undefined ? { readyTimeout: readyTimeoutMs } : {}),
		...(expectedHostDigest
			? {
					hostVerifier: (hostKey: unknown) => {
						const matched = verifyHostKeySha256(hostKey, expectedHostDigest);
						if (!matched) {
							onHostKeyMismatch();
						}
						return matched;
					},
				}
			: {}),
	};

	if (authentication === 'password') {
		if (typeof credentials.password !== 'string') {
			throw new NodeFailure('SSH-012', 'SSH Password credential "Password" must be a string.');
		}
		return {
			...baseConfig,
			password: credentials.password,
		};
	}

	const rawPrivateKey = typeof credentials.privateKey === 'string' ? credentials.privateKey : '';
	if (!rawPrivateKey.trim()) {
		throw new NodeFailure('SSH-013', 'SSH Private Key credential "Private Key" must not be empty.');
	}

	const privateKeyConfig: Config = {
		...baseConfig,
		privateKey: formatPemBlock(rawPrivateKey),
	};

	if (typeof credentials.passphrase === 'string' && credentials.passphrase.length > 0) {
		privateKeyConfig.passphrase = credentials.passphrase;
	}

	return privateKeyConfig;
}
