import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { Readable, Writable } from 'node:stream';
import type { NodeSSH, SSHExecCommandOptions } from 'node-ssh';
import type { FileEntryWithStats, SFTPWrapper, Stats } from 'ssh2';
import {
	normalizeRemotePath,
	parseOptionalOctalMode,
	resolveUploadTargetPath,
	sftpCreateDirectory,
	sftpDeletePath,
	sftpListEntries,
	sftpRenamePath,
	sftpUploadContent,
} from '../nodes/SshWithSecretStdin/sftpHelpers';
import {
	buildRemoteCommand,
	buildRemoteCommandErrorMessage,
	buildSshConnectConfig,
	executeBoundedCommand,
	expandSecretsForRedaction,
	formatPemBlock,
	parseOptionalSha256Fingerprint,
	parseOptionalTimeoutSeconds,
	parseSha256Fingerprint,
	redactSecrets,
	sanitizeErrorMessage,
	validateStdinSecret,
	verifyHostKeySha256,
	withOperationTimeout,
} from '../nodes/SshWithSecretStdin/sshSecretHelpers';

describe('validateStdinSecret', () => {
	it('accepts a non-empty single-line secret including internal spaces and symbols', () => {
		assert.equal(validateStdinSecret('My$ecret 2026!#'), 'My$ecret 2026!#');
	});

	it('rejects empty, whitespace-only, and non-string values without leaking input', () => {
		for (const bad of ['', '   ', '\t', null, undefined, 123]) {
			assert.throws(() => validateStdinSecret(bad), /non-empty single line/);
		}
	});

	it('rejects embedded newlines, carriage returns, and NUL bytes without leaking secret', () => {
		const secrets = [
			'secret\nline2',
			'secret\rline2',
			'secret\r\nline2',
			'secret\n',
			'\nsecret',
			'secret\u2028line2',
			'secret\0line2',
		];
		for (const bad of secrets) {
			assert.throws(
				() => validateStdinSecret(bad),
				(err: unknown) => {
					assert.ok(err instanceof Error);
					assert.match(err.message, /must not contain newline or NUL/);
					assert.ok(!err.message.includes('secret'));
					assert.ok(!err.message.includes('line2'));
					return true;
				},
			);
		}
	});
});

describe('parseSha256Fingerprint and verifyHostKeySha256', () => {
	it('parses OpenSSH SHA256:<base64> and hex fingerprints and verifies matching host key', () => {
		const { publicKey } = generateKeyPairSync('ed25519');
		const der = publicKey.export({ type: 'spki', format: 'der' });
		const digest = createHash('sha256').update(der).digest();
		const opensshFp = `SHA256:${digest.toString('base64').replace(/=+$/, '')}`;
		const hexFp = digest.toString('hex');
		const colonHexFp = hexFp.match(/.{2}/g)!.join(':').toUpperCase();

		for (const fp of [
			opensshFp,
			`${opensshFp}=`,
			`sha256:${opensshFp.slice(7)}`,
			hexFp,
			hexFp.toUpperCase(),
			`SHA256:${colonHexFp}`,
		]) {
			const parsed = parseSha256Fingerprint(fp);
			assert.equal(verifyHostKeySha256(der, parsed), true);
		}

		const otherDer = Buffer.concat([der, Buffer.from([1])]);
		assert.equal(verifyHostKeySha256(otherDer, parseSha256Fingerprint(opensshFp)), false);
		assert.equal(verifyHostKeySha256('not-a-buffer', parseSha256Fingerprint(opensshFp)), false);
	});

	it('rejects empty, MD5, malformed, or wrong-length fingerprints', () => {
		for (const bad of [
			'',
			'   ',
			'MD5:aa:bb:cc:dd',
			'SHA1:aaaa',
			'deadbeef',
			'SHA256:not-valid',
			'SHA256:' + 'A'.repeat(42),
		]) {
			assert.throws(() => parseSha256Fingerprint(bad));
		}
	});

	it('returns undefined for omitted/blank optional fingerprint and omits hostVerifier when unset', () => {
		for (const empty of ['', '   ', undefined, null]) {
			assert.equal(parseOptionalSha256Fingerprint(empty), undefined);
		}
		assert.throws(() => parseOptionalSha256Fingerprint('MD5:aa:bb'));

		const cfg = buildSshConnectConfig({
			authentication: 'password',
			credentials: { host: '127.0.0.1', username: 'user', port: 22, password: 'pw' },
			onHostKeyMismatch: () => {},
		});
		assert.equal(cfg.hostVerifier, undefined);
	});
});

describe('formatPemBlock', () => {
	it('keeps multiline keys untouched and formats single-line PEM keys', () => {
		const multi = '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----';
		assert.equal(formatPemBlock(multi), multi);

		const compact = '-----BEGIN PRIVATE KEY----- AAAA BBBB -----END PRIVATE KEY-----';
		assert.equal(
			formatPemBlock(compact),
			'-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----',
		);

		const escapedNewlines = '-----BEGIN OPENSSH PRIVATE KEY-----\\nAAAA\\nBBBB\\n-----END OPENSSH PRIVATE KEY-----\\n';
		assert.equal(
			formatPemBlock(escapedNewlines),
			'-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----',
		);
	});
});

describe('sanitizeErrorMessage and buildRemoteCommandErrorMessage', () => {
	it('returns deterministic host key mismatch message', () => {
		assert.match(
			sanitizeErrorMessage(new Error('raw error'), ['SuperSecret123'], true),
			/host key verification failed/i,
		);
	});

	it('redacts secrets and PEM blocks from arbitrary errors', () => {
		const raw = new Error(
			'Failed with MyTestSecret! and -----BEGIN PRIVATE KEY-----\nSECRETKEYDATA\n-----END PRIVATE KEY-----',
		);
		const sanitized = sanitizeErrorMessage(raw, ['MyTestSecret!'], false);
		assert.ok(!sanitized.includes('MyTestSecret!'));
		assert.ok(!sanitized.includes('SECRETKEYDATA'));
		assert.ok(sanitized.includes('[REDACTED]'));
		assert.ok(sanitized.includes('[REDACTED_KEY]'));
	});

	it('formats exit code and connection close messages without command/output details by default', () => {
		assert.equal(buildRemoteCommandErrorMessage(2, null), 'Remote SSH command failed with exit code 2.');
		assert.equal(
			buildRemoteCommandErrorMessage(null, 'TERM'),
			'Remote SSH command terminated by signal TERM.',
		);
		assert.equal(
			buildRemoteCommandErrorMessage(null, null),
			'Remote SSH command failed: connection closed before receiving an exit status.',
		);
	});

	it('selectively includes redacted stderr and stdout in command errors when enabled', () => {
		const secret = 'ErrSecret#2026';
		const msgOnlyStderr = buildRemoteCommandErrorMessage(1, null, {
			stdout: `out ${secret}`,
			stderr: `err ${secret}`,
			includeStderr: true,
			includeStdout: false,
			secrets: [secret],
		});
		assert.equal(msgOnlyStderr, 'Remote SSH command failed with exit code 1.\nstderr:\nerr [REDACTED]');

		const msgOnlyStdout = buildRemoteCommandErrorMessage(1, null, {
			stdout: `out ${secret}`,
			stderr: `err ${secret}`,
			includeStderr: false,
			includeStdout: true,
			secrets: [secret],
		});
		assert.equal(msgOnlyStdout, 'Remote SSH command failed with exit code 1.\nstdout:\nout [REDACTED]');

		const msgBoth = buildRemoteCommandErrorMessage(1, null, {
			stdout: `out ${secret}`,
			stderr: `err ${secret}`,
			includeStderr: true,
			includeStdout: true,
			secrets: [secret],
		});
		assert.equal(
			msgBoth,
			'Remote SSH command failed with exit code 1.\nstderr:\nerr [REDACTED]\nstdout:\nout [REDACTED]',
		);
	});

	it('validates SSH credential config fields cleanly', () => {
		const digest = Buffer.alloc(32, 1);
		assert.throws(() =>
			buildSshConnectConfig({
				authentication: 'password',
				credentials: { host: '', username: 'user', port: 22, password: 'pw' },
				expectedHostDigest: digest,
				onHostKeyMismatch: () => {},
			}),
		);
		assert.throws(() =>
			buildSshConnectConfig({
				authentication: 'privateKey',
				credentials: { host: '127.0.0.1', username: 'user', port: 22, privateKey: '' },
				expectedHostDigest: digest,
				onHostKeyMismatch: () => {},
			}),
		);
	});
});

describe('expandSecretsForRedaction, redactSecrets, and buildRemoteCommand', () => {
	it('masks short values in text while keeping unrelated words and numbers intact', () => {
		const secrets = expandSecretsForRedaction('a.b', { password: '1' });
		assert.equal(redactSecrets('key=a.b id=1 num=101 aXb', secrets), 'key=[REDACTED] id=[REDACTED] num=101 aXb');
		assert.equal(redactSecrets('password=' + Buffer.from('a.b').toString('base64'), secrets), 'password=[REDACTED]');
	});

	it('rejects large combined output as it arrives, before collecting all of it', async () => {
		const client = {
			execCommand: async (_command: string, opts: SSHExecCommandOptions) => {
				assert.equal(opts.noBuffer, true);
				const chunk = Buffer.alloc(1024 * 1024);
				for (let i = 0; i < 16; i++) opts.onStdout!(chunk);
				opts.onStderr!(Buffer.from('x'));
				assert.fail('Output should have been stopped');
			},
		} as unknown as NodeSSH;
		await assert.rejects(executeBoundedCommand(client, 'demo', {}), { code: 'SSH-048' });
	});

	it('redacts full user:pass, password suffix, and base64 Basic auth longest-first without breaking paths', () => {
		const secrets = expandSecretsForRedaction('admin:strongpassword', { password: 'sshLoginPw' });
		const input =
			'URL=/dav.php/calendars/admin/123 creds=admin:strongpassword pw=strongpassword auth=Basic ' +
			Buffer.from('admin:strongpassword').toString('base64');
		const out = redactSecrets(input, secrets);
		assert.equal(out, 'URL=/dav.php/calendars/admin/123 creds=[REDACTED] pw=[REDACTED] auth=Basic [REDACTED]');

		const sshSecretVariants = expandSecretsForRedaction('', {
			password: 'ssh Login!Pw*',
			passphrase: 'key:Pass(Word)',
		});
		const b64Ssh = Buffer.from('ssh Login!Pw*').toString('base64');
		const formSsh = new URLSearchParams({ p: 'ssh Login!Pw*' }).toString();
		const b64Passphrase = Buffer.from('Pass(Word)').toString('base64');
		assert.equal(
			redactSecrets(`b64=${b64Ssh} ${formSsh} pp=${b64Passphrase}`, sshSecretVariants),
			'b64=[REDACTED] p=[REDACTED] pp=[REDACTED]',
		);
	});

	it('builds stdin and env remote commands cleanly', () => {
		assert.equal(buildRemoteCommand('7z a -p out.7z dir', 'stdin'), '7z a -p out.7z dir');
		assert.equal(
			buildRemoteCommand('curl -u "$SSH_SECRET" http://host', 'env'),
			'IFS= read -r SSH_SECRET && export SSH_SECRET || exit 1\ncurl -u "$SSH_SECRET" http://host',
		);
	});
});

describe('timeout and SFTP path/mode helpers', () => {
	it('parses optional timeout seconds cleanly and enforces bounds', () => {
		assert.equal(parseOptionalTimeoutSeconds(undefined, 'Timeout'), undefined);
		assert.equal(parseOptionalTimeoutSeconds('', 'Timeout'), undefined);
		assert.equal(parseOptionalTimeoutSeconds(0, 'Timeout'), undefined);
		assert.equal(parseOptionalTimeoutSeconds(15, 'Timeout'), 15000);
		assert.equal(parseOptionalTimeoutSeconds('2.5', 'Timeout'), 2500);
		assert.throws(() => parseOptionalTimeoutSeconds(-1, 'Timeout'));
		assert.throws(() => parseOptionalTimeoutSeconds('abc', 'Timeout'));
	});

	it('triggers timeout callback and rejects when withOperationTimeout expires', async () => {
		let cleaned = false;
		await assert.rejects(
			() =>
				withOperationTimeout(
					new Promise((resolve) => setTimeout(resolve, 200)),
					15,
					() => {
						cleaned = true;
					},
					'SFTP operation',
				),
			/timed out after 15ms/i,
		);
		assert.equal(cleaned, true);
	});

	it('normalizes remote SFTP paths, resolves directory upload names, and validates octal modes', () => {
		assert.equal(normalizeRemotePath(' /tmp/dir/../file.txt '), '/tmp/file.txt');
		assert.equal(normalizeRemotePath('/tmp/dir/'), '/tmp/dir/');
		assert.throws(() => normalizeRemotePath('   '));

		assert.equal(resolveUploadTargetPath('/uploads/', 'backup.7z'), '/uploads/backup.7z');
		assert.equal(resolveUploadTargetPath('/uploads/', 'folder\\notes.txt'), '/uploads/notes.txt');
		assert.throws(() => resolveUploadTargetPath('/uploads/', 'folder\\'));
		assert.equal(resolveUploadTargetPath('/uploads/exact.7z', 'ignored.7z'), '/uploads/exact.7z');
		assert.throws(() => resolveUploadTargetPath('/uploads/'));

		assert.equal(parseOptionalOctalMode(undefined), undefined);
		assert.equal(parseOptionalOctalMode(''), undefined);
		assert.equal(parseOptionalOctalMode('0644'), 0o644);
		assert.equal(parseOptionalOctalMode('755'), 0o755);
		assert.throws(() => parseOptionalOctalMode('999'));
	});

	it('prevents unhandled rejection on SFTP upload write errors, detects symlink loops, and applies mkdir mode only on target dir', async () => {
		const unhandled: unknown[] = [];
		const onUnhandled = (reason: unknown): void => {
			unhandled.push(reason);
		};
		process.on('unhandledRejection', onUnhandled);
		try {
			const failingSftp = {
				lstat: (_path: string, cb: (err?: Error | null, stats?: Stats) => void) =>
					cb(Object.assign(new Error('ENOENT'), { code: 2 })),
				mkdir: (_path: string, cb: (err?: Error | null) => void) => cb(null),
				createWriteStream: () => {
					const ws = new Writable({
						write(_chunk, _enc, cb) {
							cb(new Error('disk full'));
						},
					});
					return ws;
				},
			} as unknown as SFTPWrapper;

			await assert.rejects(
				() =>
					sftpUploadContent(failingSftp, Buffer.from('payload'), '/uploads/test.bin', {
						overwrite: true,
						createDirectories: false,
						atomic: false,
					}),
				/disk full/,
			);
			await new Promise((r) => setTimeout(r, 20));
			assert.equal(unhandled.length, 0);
		} finally {
			process.off('unhandledRejection', onUnhandled);
		}

		// Symlink cycle detection in sftpListEntries
		const mkStats = (mode: number): Stats =>
			({
				mode,
				size: 0,
				uid: 0,
				gid: 0,
				atime: 0,
				mtime: 0,
				isDirectory: () => (mode & 0o170000) === 0o040000,
				isFile: () => (mode & 0o170000) === 0o100000,
				isSymbolicLink: () => (mode & 0o170000) === 0o120000,
			}) as unknown as Stats;

		const loopSftp = {
			realpath: (p: string, cb: (err: Error | undefined, resolved: string) => void) =>
				cb(undefined, p === '/root/loop' ? '/root' : p),
			readdir: (dir: string, cb: (err: Error | undefined, list: FileEntryWithStats[]) => void) => {
				if (dir === '/root') {
					cb(undefined, [
						{
							filename: 'loop',
							longname: 'lrwxrwxrwx 1 u g 4 loop -> /root',
							attrs: mkStats(0o120777) as unknown as FileEntryWithStats['attrs'],
						},
						{
							filename: 'file.txt',
							longname: '-rw-r--r-- 1 u g 0 file.txt',
							attrs: mkStats(0o100644) as unknown as FileEntryWithStats['attrs'],
						},
					]);
					return;
				}
				cb(new Error(`Unexpected readdir ${dir}`), []);
			},
			stat: (_p: string, cb: (err: Error | undefined, stats: Stats) => void) =>
				cb(undefined, mkStats(0o040755)),
		} as unknown as SFTPWrapper;

		const entries = await sftpListEntries(loopSftp, '/root', {
			recursive: true,
			followSymlinks: true,
		});
		assert.deepEqual(
			entries.map((e) => e.path),
			['/root/file.txt', '/root/loop'],
		);

		// sftpCreateDirectory applies mode only to target dir via chmod, not intermediate parents
		const mkdirCalls: Array<{ path: string; hasMode: boolean }> = [];
		const chmodCalls: Array<{ path: string; mode: number }> = [];
		const existing = new Set<string>(['/']);
		const dirSftp = {
			stat: (p: string, cb: (err: Error | undefined, stats: Stats) => void) => {
				if (existing.has(p)) {
					cb(undefined, mkStats(0o040755));
				} else {
					cb(Object.assign(new Error('ENOENT'), { code: 2 }), undefined as unknown as Stats);
				}
			},
			mkdir: (
				p: string,
				attrsOrCb: { mode?: number } | ((err?: Error | null) => void),
				maybeCb?: (err?: Error | null) => void,
			) => {
				const hasAttrs = typeof attrsOrCb === 'object';
				const cb = hasAttrs ? maybeCb! : attrsOrCb;
				mkdirCalls.push({ path: p, hasMode: hasAttrs && attrsOrCb.mode !== undefined });
				existing.add(p);
				cb(null);
			},
			chmod: (p: string, mode: number, cb: (err?: Error | null) => void) => {
				chmodCalls.push({ path: p, mode });
				cb(null);
			},
		} as unknown as SFTPWrapper;

		await sftpCreateDirectory(dirSftp, '/parent/child/target', true, 0o750);
		assert.deepEqual(mkdirCalls, [
			{ path: '/parent', hasMode: false },
			{ path: '/parent/child', hasMode: false },
			{ path: '/parent/child/target', hasMode: true },
		]);
		assert.deepEqual(chmodCalls, [{ path: '/parent/child/target', mode: 0o750 }]);
		assert.deepEqual(await sftpCreateDirectory(dirSftp, '/parent/child/target', true, 0o700),
			{ created: false, path: '/parent/child/target' });
		assert.equal(chmodCalls.length, 1);
	});
});

describe('SFTP file preservation', () => {
	it('never deletes a destination after a failed move, including a failed upload swap', async () => {
		const removed: string[] = [];
		const mode = 0o100600;
		const sftp = {
			lstat: (_p: string, cb: Function) => cb(null, { mode }),
			ext_openssh_rename: (_a: string, _b: string, cb: Function) => cb({ code: 8 }),
			rename: (_a: string, _b: string, cb: Function) => cb(new Error('rename failed')),
			unlink: (p: string, cb: Function) => { removed.push(p); cb(); },
			createWriteStream: (_path: string, opts: { flags: string; mode: number }) => {
				assert.deepEqual(opts, { flags: 'wx', mode: 0o600 });
				const stream = new Writable({ write(_chunk, _enc, cb) { cb(); } });
				queueMicrotask(() => stream.emit('open'));
				return stream;
			},
		} as unknown as SFTPWrapper;
		await assert.rejects(sftpRenamePath(sftp, '/missing', '/original', true), { code: 'SSH-041' });
		assert.deepEqual(removed, []);
		await assert.rejects(sftpUploadContent(sftp, Buffer.from('new'), '/original', {
			atomic: true, overwrite: true, createDirectories: false,
		}), { code: 'SSH-041' });
		assert.equal(removed.length, 1);
		assert.match(removed[0], /^\/\.original\.[a-f0-9]+\.tmp$/);
	});

	it('requires exclusive creation when overwrite is off and closes the source on early failure', async () => {
		let exists = true;
		const sftp = {
			lstat: (_p: string, cb: Function) => exists ? cb(null, { mode: 0o100600 }) : cb({ code: 2 }),
			createWriteStream: (_p: string, opts: { flags: string; mode: number }) => {
				assert.deepEqual(opts, { flags: 'wx', mode: 0o600 });
				throw new Error('Another writer created the file');
			},
		} as unknown as SFTPWrapper;
		for (exists of [true, false]) {
			const source = Readable.from('data');
			await assert.rejects(sftpUploadContent(sftp, source, '/file', {
				atomic: false, overwrite: false, createDirectories: false,
			}), exists ? /already exists/ : /Another writer/);
			assert.ok(source.destroyed);
		}
	});

	it('preserves access on replacement and verifies the resulting mode', async () => {
		for (const atomic of [true, false]) {
			let mode = 0o640;
			let moved = false;
			const sftp = {
				lstat: (_p: string, cb: Function) => cb(null, { mode: 0o100000 | mode }),
				createWriteStream: (_p: string, opts: { mode: number }) => {
					mode = opts.mode;
					assert.equal(mode, atomic ? 0o600 : 0o640);
					return new Writable({ write(_chunk, _enc, cb) { cb(); } });
				},
				chmod: (_p: string, value: number, cb: Function) => { mode = value; cb(); },
				ext_openssh_rename: (_a: string, _b: string, cb: Function) => { moved = true; cb(); },
			} as unknown as SFTPWrapper;
			await sftpUploadContent(sftp, Buffer.from('new'), '/file', { atomic, overwrite: true, createDirectories: false });
			assert.equal(mode, 0o640);
			assert.equal(moved, atomic);
		}
	});

	it('removes only the link with or without a trailing slash and refuses ambiguous directories', async () => {
		const removed: string[] = [];
		const sftp = {
			lstat: (p: string, cb: Function) => cb(null, { mode: p === '/link' ? 0o120777 : 0o040755 }),
			unlink: (p: string, cb: Function) => { removed.push(p); cb(); },
			realpath: (p: string, cb: Function) => cb(null, p === '.' ? '/home/user' : p),
			readdir: () => assert.fail('Unexpected recursive deletion'),
		} as unknown as SFTPWrapper;
		for (const name of ['/link', '/link/']) await sftpDeletePath(sftp, name, true);
		for (const name of ['.', 'folder/..', '../', '/home', '/home/user/']) {
			await assert.rejects(sftpDeletePath(sftp, name, true), { code: 'SSH-045' });
		}
		await assert.rejects(sftpDeletePath(sftp, '/', true), { code: 'SSH-027' });
		assert.deepEqual(removed, ['/link', '/link']);
	});

	it('uses target metadata for followed links and stops walking when a path cannot be confirmed', async () => {
		const sftp = {
			readdir: (_p: string, cb: Function) => cb(null, [{
				filename: 'link', longname: 'lrwxrwxrwx link', attrs: { mode: 0o120777 },
			}]),
			stat: (_p: string, cb: Function) => cb(null, { mode: 0o100600 }),
			realpath: (_p: string, cb: Function) => cb(new Error('unsupported')),
		} as unknown as SFTPWrapper;
		const [entry] = await sftpListEntries(sftp, '/', { recursive: false, followSymlinks: true });
		assert.equal(entry.type, '-');
		assert.equal(entry.rights, 'rw-------');
		await assert.rejects(sftpListEntries(sftp, '/', { recursive: true, followSymlinks: true }), { code: 'SSH-044' });
	});
});
