import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import type { IBinaryData, IExecuteFunctions, INode, INodeExecutionData, INodeParameters } from 'n8n-workflow';
import { NodeHelpers, NodeOperationError } from 'n8n-workflow';
import { NodeSSH } from 'node-ssh';
import type { SFTPWrapper } from 'ssh2';
import { Server, utils as ssh2Utils } from 'ssh2';
import { SshStdinSecret } from '../credentials/SshStdinSecret.credentials';
import { SshWithSecretStdin } from '../nodes/SshWithSecretStdin/SshWithSecretStdin.node';

const SFTP_STATUS = ssh2Utils.sftp.STATUS_CODE;
const flagsToString = ssh2Utils.sftp.flagsToString;

interface CapturedExec {
	command: string;
	ptyRequested: boolean;
	stdinReceived: string;
	stopped?: boolean;
	terminationRequested?: boolean;
}

interface TestSshServer {
	port: number;
	hostFingerprint: string;
	wrongFingerprint: string;
	clientPrivateKey: string;
	clientPassphrase: string;
	sftpRoot: string;
	execLog: CapturedExec[];
	activeConnections: number;
	totalConnections: number;
	dropOnNextExec: boolean;
	sftpDelayMs: number;
	close: () => Promise<void>;
}

function resolve7zBinary(): string | null {
	for (const candidate of ['7z', '7zz', '7za']) {
		try {
			const out = execFileSync('which', [candidate], { encoding: 'utf8' }).trim();
			if (out) return out;
		} catch {
			// continue searching
		}
	}
	return null;
}

function mapSftpToLocalPath(sftpRoot: string, remotePath: string): string {
	const cleaned = path.posix.normalize(remotePath || '/').replace(/^\/+/, '');
	const resolved = path.resolve(sftpRoot, cleaned);
	const rootWithSep = sftpRoot.endsWith(path.sep) ? sftpRoot : `${sftpRoot}${path.sep}`;
	if (resolved !== sftpRoot && !resolved.startsWith(rootWithSep)) {
		throw Object.assign(new Error('Path escapes test SFTP root'), { code: 'EACCES' });
	}
	return resolved;
}

function toSftpAttrs(st: fs.Stats) {
	return {
		mode: st.mode,
		uid: st.uid,
		gid: st.gid,
		size: st.size,
		atime: Math.floor(st.atimeMs / 1000),
		mtime: Math.floor(st.mtimeMs / 1000),
	};
}

function formatLongname(name: string, st: fs.Stats): string {
	const typeChar = st.isSymbolicLink() ? 'l' : st.isDirectory() ? 'd' : '-';
	const bits = st.mode & 0o777;
	let perms = '';
	for (let shift = 6; shift >= 0; shift -= 3) {
		const triad = (bits >> shift) & 0o7;
		perms += `${triad & 4 ? 'r' : '-'}${triad & 2 ? 'w' : '-'}${triad & 1 ? 'x' : '-'}`;
	}
	return `${typeChar}${perms} 1 ${st.uid} ${st.gid} ${st.size} Jan 01 00:00 ${name}`;
}

function mapFsErrorToStatus(err: unknown): number {
	const code = (err as { code?: string })?.code;
	if (code === 'ENOENT') return SFTP_STATUS.NO_SUCH_FILE;
	if (code === 'EACCES' || code === 'EPERM') return SFTP_STATUS.PERMISSION_DENIED;
	return SFTP_STATUS.FAILURE;
}

async function startTestSshServer(options: {
	passwordUser: string;
	passwordSecret: string;
	binDir: string;
	sftpRoot: string;
}): Promise<TestSshServer> {
	const tmpKeysDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-test-keys-'));
	const hostKeyPath = path.join(tmpKeysDir, 'ssh_host_ed25519_key');
	const clientKeyPath = path.join(tmpKeysDir, 'client_rsa_key');
	const clientPassphrase = 'ClientKeyPassphrase#42';

	execFileSync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-f', hostKeyPath, '-q']);
	execFileSync('ssh-keygen', ['-t', 'rsa', '-b', '2048', '-N', clientPassphrase, '-f', clientKeyPath, '-q']);

	const hostPrivateKey = fs.readFileSync(hostKeyPath, 'utf8');
	const clientPrivateKey = fs.readFileSync(clientKeyPath, 'utf8');
	const clientPubParsed = ssh2Utils.parseKey(fs.readFileSync(`${clientKeyPath}.pub`, 'utf8'));
	if (clientPubParsed instanceof Error || Array.isArray(clientPubParsed)) {
		throw new Error('Failed to parse generated client public key');
	}
	const clientPubRaw = clientPubParsed.getPublicSSH();

	const hostPubLine = fs.readFileSync(`${hostKeyPath}.pub`, 'utf8').trim().split(/\s+/)[1];
	const hostPubBuf = Buffer.from(hostPubLine, 'base64');
	const hostDigest = createHash('sha256').update(hostPubBuf).digest();
	const hostFingerprint = `SHA256:${hostDigest.toString('base64').replace(/=+$/, '')}`;

	const wrongDigest = Buffer.from(hostDigest);
	wrongDigest[0] ^= 0xff;
	const wrongFingerprint = `SHA256:${wrongDigest.toString('base64').replace(/=+$/, '')}`;

	const execLog: CapturedExec[] = [];
	const state = {
		activeConnections: 0,
		totalConnections: 0,
		dropOnNextExec: false,
		sftpDelayMs: 0,
	};

	const server = new Server({
		hostKeys: [hostPrivateKey],
		// ssh2 ignores session signal events after stdin EOF, so observe the request at arrival.
		debug: (line) => {
			const last = execLog.at(-1);
			if (last && /Inbound: CHANNEL_REQUEST .*signal: TERM/.test(line)) last.terminationRequested = true;
		},
	}, (client) => {
		state.activeConnections += 1;
		state.totalConnections += 1;

		client.on('error', () => {
			// Ignore expected client disconnect/KEX abort errors in negative tests
		});

		client.on('close', () => {
			state.activeConnections -= 1;
		});

		client.on('authentication', (ctx) => {
			if (
				ctx.method === 'password' &&
				ctx.username === options.passwordUser &&
				ctx.password === options.passwordSecret
			) {
				ctx.accept();
				return;
			}
			if (
				ctx.method === 'publickey' &&
				ctx.username === options.passwordUser &&
				ctx.key.algo === clientPubParsed.type &&
				ctx.key.data.equals(clientPubRaw)
			) {
				if (ctx.signature && ctx.blob) {
					if (clientPubParsed.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true) {
						ctx.accept();
						return;
					}
				} else {
					ctx.accept();
					return;
				}
			}
			ctx.reject(['password', 'publickey']);
		});

		client.on('ready', () => {
			client.on('session', (accept) => {
				const session = accept();
				let ptyRequested = false;

				session.on('pty', (acceptPty) => {
					ptyRequested = true;
					acceptPty();
				});

				session.on('exec', (acceptExec, _rejectExec, info) => {
					const stream = acceptExec();
					const captured: CapturedExec = {
						command: info.command,
						ptyRequested,
						stdinReceived: '',
					};
					execLog.push(captured);

					if (state.dropOnNextExec) {
						state.dropOnNextExec = false;
						stream.end();
						client.end();
						return;
					}

					const child = spawn('/bin/sh', ['-c', info.command], {
						env: {
							...process.env,
							PATH: `${options.binDir}:${process.env.PATH ?? ''}`,
						},
						stdio: ['pipe', 'pipe', 'pipe'],
					});
					session.once('signal', (_accept, _reject, info) => {
						if (info.name === 'TERM' || info.name === 'SIGTERM') {
							captured.terminationRequested = true;
							child.kill('SIGTERM');
						}
					});
					const stop = () => {
						if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
					};
					client.once('close', stop);

					stream.on('data', (chunk: Buffer) => {
						captured.stdinReceived += chunk.toString('utf8');
						child.stdin.write(chunk);
					});
					stream.on('end', () => {
						child.stdin.end();
					});

					child.stdout.on('data', (chunk: Buffer) => {
						stream.write(chunk);
					});
					child.stderr.on('data', (chunk: Buffer) => {
						stream.stderr.write(chunk);
					});
					child.on('close', (code, signal) => {
						captured.stopped = true;
						client.off('close', stop);
						if (stream.destroyed) return;
						if (code !== null) {
							stream.exit(code);
						} else if (signal) {
							stream.exit(signal, false);
						}
						stream.end();
					});
				});

				session.on('sftp', (acceptSftp) => {
					const sftp = acceptSftp();
					const openFiles = new Map<number, { fd: number; path: string }>();
					const openDirs = new Map<number, { dirPath: string; readDone: boolean }>();
					let nextHandleId = 1;

					const makeHandle = (id: number): Buffer => {
						const buf = Buffer.alloc(4);
						buf.writeUInt32BE(id, 0);
						return buf;
					};

					const withOptionalDelay = (fn: () => void) => {
						if (state.sftpDelayMs > 0) {
							setTimeout(fn, state.sftpDelayMs);
						} else {
							fn();
						}
					};

					sftp.on('REALPATH', (reqId, remotePath) => {
						try {
							const local = fs.realpathSync(mapSftpToLocalPath(options.sftpRoot, remotePath));
							const filename = '/' + path.relative(options.sftpRoot, local);
							sftp.name(reqId, [{ filename, longname: filename, attrs: toSftpAttrs(fs.statSync(local)) }]);
						} catch (error) {
							sftp.status(reqId, mapFsErrorToStatus(error));
						}
					});

					sftp.on('OPEN', (reqId, filename, flags, attrs) => {
						withOptionalDelay(() => {
							try {
								const localPath = mapSftpToLocalPath(options.sftpRoot, filename);
								const modeStr = flagsToString(flags);
								if (!modeStr) {
									sftp.status(reqId, SFTP_STATUS.BAD_MESSAGE);
									return;
								}
								const mode = attrs?.mode !== undefined ? attrs.mode & 0o777 : 0o666;
								const fd = fs.openSync(localPath, modeStr, mode);
								const id = nextHandleId++;
								openFiles.set(id, { fd, path: localPath });
								sftp.handle(reqId, makeHandle(id));
							} catch (err) {
								sftp.status(reqId, mapFsErrorToStatus(err));
							}
						});
					});

					sftp.on('READ', (reqId, handle, offset, len) => {
						const entry = openFiles.get(handle.readUInt32BE(0));
						if (!entry) {
							sftp.status(reqId, SFTP_STATUS.FAILURE);
							return;
						}
						try {
							const buf = Buffer.alloc(len);
							const bytesRead = fs.readSync(entry.fd, buf, 0, len, offset);
							if (bytesRead === 0) {
								sftp.status(reqId, SFTP_STATUS.EOF);
							} else {
								sftp.data(reqId, buf.subarray(0, bytesRead));
							}
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('WRITE', (reqId, handle, offset, data) => {
						const entry = openFiles.get(handle.readUInt32BE(0));
						if (!entry) {
							sftp.status(reqId, SFTP_STATUS.FAILURE);
							return;
						}
						try {
							fs.writeSync(entry.fd, data, 0, data.length, offset);
							sftp.status(reqId, SFTP_STATUS.OK);
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('FSTAT', (reqId, handle) => {
						const entry = openFiles.get(handle.readUInt32BE(0));
						if (!entry) {
							sftp.status(reqId, SFTP_STATUS.FAILURE);
							return;
						}
						try {
							sftp.attrs(reqId, toSftpAttrs(fs.fstatSync(entry.fd)));
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('CLOSE', (reqId, handle) => {
						const id = handle.readUInt32BE(0);
						const fileEntry = openFiles.get(id);
						if (fileEntry) {
							try {
								fs.closeSync(fileEntry.fd);
							} finally {
								openFiles.delete(id);
							}
							sftp.status(reqId, SFTP_STATUS.OK);
							return;
						}
						if (openDirs.delete(id)) {
							sftp.status(reqId, SFTP_STATUS.OK);
							return;
						}
						sftp.status(reqId, SFTP_STATUS.FAILURE);
					});

					sftp.on('STAT', (reqId, remotePath) => {
						withOptionalDelay(() => {
							try {
								const localPath = mapSftpToLocalPath(options.sftpRoot, remotePath);
								sftp.attrs(reqId, toSftpAttrs(fs.statSync(localPath)));
							} catch (err) {
								sftp.status(reqId, mapFsErrorToStatus(err));
							}
						});
					});

					sftp.on('LSTAT', (reqId, remotePath) => {
						withOptionalDelay(() => {
							try {
								const localPath = mapSftpToLocalPath(options.sftpRoot, remotePath);
								sftp.attrs(reqId, toSftpAttrs(fs.lstatSync(localPath)));
							} catch (err) {
								sftp.status(reqId, mapFsErrorToStatus(err));
							}
						});
					});

					sftp.on('SETSTAT', (reqId, remotePath, attrs) => {
						try {
							const localPath = mapSftpToLocalPath(options.sftpRoot, remotePath);
							if (attrs?.mode !== undefined) {
								fs.chmodSync(localPath, attrs.mode & 0o777);
							}
							sftp.status(reqId, SFTP_STATUS.OK);
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('OPENDIR', (reqId, remotePath) => {
						withOptionalDelay(() => {
							try {
								const localPath = mapSftpToLocalPath(options.sftpRoot, remotePath);
								const st = fs.statSync(localPath);
								if (!st.isDirectory()) {
									sftp.status(reqId, SFTP_STATUS.FAILURE);
									return;
								}
								const id = nextHandleId++;
								openDirs.set(id, { dirPath: localPath, readDone: false });
								sftp.handle(reqId, makeHandle(id));
							} catch (err) {
								sftp.status(reqId, mapFsErrorToStatus(err));
							}
						});
					});

					sftp.on('READDIR', (reqId, handle) => {
						const dirState = openDirs.get(handle.readUInt32BE(0));
						if (!dirState) {
							sftp.status(reqId, SFTP_STATUS.FAILURE);
							return;
						}
						if (dirState.readDone) {
							sftp.status(reqId, SFTP_STATUS.EOF);
							return;
						}
						try {
							const names = fs.readdirSync(dirState.dirPath);
							const entries = names.map((name) => {
								const st = fs.lstatSync(path.join(dirState.dirPath, name));
								return {
									filename: name,
									longname: formatLongname(name, st),
									attrs: toSftpAttrs(st),
								};
							});
							dirState.readDone = true;
							sftp.name(reqId, entries);
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('MKDIR', (reqId, remotePath, attrs) => {
						try {
							const localPath = mapSftpToLocalPath(options.sftpRoot, remotePath);
							fs.mkdirSync(localPath, attrs?.mode ? { mode: attrs.mode & 0o777 } : undefined);
							sftp.status(reqId, SFTP_STATUS.OK);
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('RMDIR', (reqId, remotePath) => {
						try {
							const localPath = mapSftpToLocalPath(options.sftpRoot, remotePath);
							fs.rmdirSync(localPath);
							sftp.status(reqId, SFTP_STATUS.OK);
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('REMOVE', (reqId, remotePath) => {
						try {
							const localPath = mapSftpToLocalPath(options.sftpRoot, remotePath);
							fs.unlinkSync(localPath);
							sftp.status(reqId, SFTP_STATUS.OK);
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('RENAME', (reqId, oldPath, newPath) => {
						try {
							const localOld = mapSftpToLocalPath(options.sftpRoot, oldPath);
							const localNew = mapSftpToLocalPath(options.sftpRoot, newPath);
							fs.renameSync(localOld, localNew);
							sftp.status(reqId, SFTP_STATUS.OK);
						} catch (err) {
							sftp.status(reqId, mapFsErrorToStatus(err));
						}
					});

					sftp.on('EXTENDED', (reqId, extName, extData) => {
						if (extName === 'posix-rename@openssh.com') {
							try {
								const len1 = extData.readUInt32BE(0);
								const oldPath = extData.subarray(4, 4 + len1).toString('utf8');
								const len2 = extData.readUInt32BE(4 + len1);
								const newPath = extData.subarray(8 + len1, 8 + len1 + len2).toString('utf8');
								const localOld = mapSftpToLocalPath(options.sftpRoot, oldPath);
								const localNew = mapSftpToLocalPath(options.sftpRoot, newPath);
								fs.renameSync(localOld, localNew);
								sftp.status(reqId, SFTP_STATUS.OK);
							} catch (err) {
								sftp.status(reqId, mapFsErrorToStatus(err));
							}
							return;
						}
						sftp.status(reqId, SFTP_STATUS.OP_UNSUPPORTED);
					});
				});
			});
		});
	});

	await new Promise<void>((resolve) => {
		server.listen(0, '127.0.0.1', () => resolve());
	});

	const addr = server.address();
	if (!addr || typeof addr === 'string') {
		throw new Error('Failed to get SSH test server port');
	}

	return {
		port: addr.port,
		hostFingerprint,
		wrongFingerprint,
		clientPrivateKey,
		clientPassphrase,
		sftpRoot: options.sftpRoot,
		execLog,
		get activeConnections() {
			return state.activeConnections;
		},
		get totalConnections() {
			return state.totalConnections;
		},
		get dropOnNextExec() {
			return state.dropOnNextExec;
		},
		set dropOnNextExec(val: boolean) {
			state.dropOnNextExec = val;
		},
		get sftpDelayMs() {
			return state.sftpDelayMs;
		},
		set sftpDelayMs(val: number) {
			state.sftpDelayMs = val;
		},
		close: async () => {
			await new Promise<void>((resolve) => server.close(() => resolve()));
			fs.rmSync(tmpKeysDir, { recursive: true, force: true });
		},
	};
}

function createMockExecuteContext(opts: {
	parameters: INodeParameters;
	credentials: Record<string, Record<string, unknown>>;
	continueOnFail?: boolean;
	inputItems?: INodeExecutionData[];
	binaryBuffers?: Map<string, Buffer>;
	itemCredentials?: Record<string, Record<string, unknown>>[];
	signal?: AbortSignal;
}): IExecuteFunctions {
	const fakeNode: INode = {
		id: 'test-node-1',
		name: 'SSH+',
		type: '@yrmuq/n8n-nodes-ssh-plus.sshPlus',
		typeVersion: 1,
		position: [0, 0],
		parameters: opts.parameters,
	};
	const items: INodeExecutionData[] = opts.inputItems ?? [{ json: { date: '2026-11-29' } }];
	const buffers = opts.binaryBuffers ?? new Map<string, Buffer>();

	return {
		getInputData: () => items,
		getNodeParameter: (name: string, _itemIndex: number, fallback?: unknown) => {
			if (name in opts.parameters) {
				return opts.parameters[name];
			}
			if (name.includes('.')) {
				const parts = name.split('.');
				let cur: unknown = opts.parameters;
				for (const part of parts) {
					if (cur && typeof cur === 'object' && part in (cur as Record<string, unknown>)) {
						cur = (cur as Record<string, unknown>)[part];
					} else {
						cur = undefined;
						break;
					}
				}
				if (cur !== undefined) {
					return cur;
				}
			}
			return fallback;
		},
		getExecutionCancelSignal: () => opts.signal,
		getCredentials: async (type: string, index = 0) => {
			const cred = (opts.itemCredentials?.[index] ?? opts.credentials)[type];
			if (!cred) {
				throw new Error(`Missing test credential: ${type}`);
			}
			return cred;
		},
		getNode: () => fakeNode,
		continueOnFail: () => opts.continueOnFail ?? false,
		helpers: {
			assertBinaryData: (itemIndex: number, propertyName: string): IBinaryData => {
				const binary = items[itemIndex]?.binary?.[propertyName];
				if (!binary) {
					throw new Error(`No binary data found in property "${propertyName}" for item ${itemIndex}`);
				}
				return binary;
			},
			getBinaryDataBuffer: async (itemIndex: number, propertyName: string): Promise<Buffer> => {
				const binary = items[itemIndex]?.binary?.[propertyName];
				if (!binary) {
					throw new Error(`No binary data found in property "${propertyName}"`);
				}
				if (binary.id && buffers.has(binary.id)) {
					return buffers.get(binary.id)!;
				}
				return Buffer.from(binary.data, 'base64');
			},
			getBinaryStream: async (binaryDataId: string): Promise<Readable> => {
				const buf = buffers.get(binaryDataId);
				if (!buf) {
					throw new Error(`Missing binary stream id: ${binaryDataId}`);
				}
				return Readable.from(buf);
			},
			prepareBinaryData: async (
				data: Buffer | Readable,
				filePath?: string,
				mimeType?: string,
			): Promise<IBinaryData> => {
				let buffer: Buffer;
				if (Buffer.isBuffer(data)) {
					buffer = data;
				} else {
					const chunks: Buffer[] = [];
					for await (const chunk of data) {
						chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
					}
					buffer = Buffer.concat(chunks);
				}
				return {
					data: buffer.toString('base64'),
					fileName: filePath,
					mimeType: mimeType ?? 'application/octet-stream',
				};
			},
		},
	} as unknown as IExecuteFunctions;
}

describe('SshWithSecretStdin node integration', () => {
	let workDir: string;
	let binDir: string;
	let sftpRoot: string;
	let sevenZipPath: string | null;
	let sshServer: TestSshServer;

	async function waitForDisconnect(): Promise<void> {
		for (let attempt = 0; attempt < 100 && sshServer.activeConnections > 0; attempt++) {
			await new Promise((resolve) => setTimeout(resolve, 20));
		}
	}

	before(async () => {
		workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'n8n-ssh-stdin-test-'));
		binDir = path.join(workDir, 'bin');
		sftpRoot = path.join(workDir, 'sftp-root');
		fs.mkdirSync(binDir, { recursive: true });
		fs.mkdirSync(sftpRoot, { recursive: true });

		sevenZipPath = resolve7zBinary();
		if (sevenZipPath) {
			fs.symlinkSync(sevenZipPath, path.join(binDir, '7z'));
		}

		sshServer = await startTestSshServer({
			passwordUser: 'backupuser',
			passwordSecret: 'SshLoginPass#99',
			binDir,
			sftpRoot,
		});
	});

	after(async () => {
		await sshServer.close();
		fs.rmSync(workDir, { recursive: true, force: true });
	});

	it('exposes Resource/Operation metadata, Authentication first, and conditional Enable Password credential visibility', () => {
		const node = new SshWithSecretStdin();
		const cred = new SshStdinSecret();

		assert.equal(node.description.displayName, 'SSH+');
		assert.equal(node.description.name, 'sshPlus');
		assert.equal(node.description.defaults.name, 'SSH+');
		assert.equal(cred.displayName, 'SSH+ Password');
		assert.equal(cred.name, 'sshPlusPassword');

		assert.equal(node.description.properties[0]?.name, 'authentication');
		assert.equal(node.description.properties[1]?.name, 'resource');
		assert.equal(node.description.properties[2]?.name, 'operation');

		const creds = node.description.credentials ?? [];
		assert.deepEqual(
			creds.map((c) => ({ name: c.name, displayName: c.displayName })),
			[
				{ name: 'sshPassword', displayName: 'Credential' },
				{ name: 'sshPrivateKey', displayName: 'Credential' },
				{ name: 'sshPlusPassword', displayName: 'Password' },
			],
		);

		// Default Command mode without Enable Password hides sshPlusPassword
		assert.deepEqual(
			creds
				.filter((c) =>
					NodeHelpers.displayParameter(
						{ authentication: 'password', resource: 'command', options: {} },
						c,
						null,
						node.description,
					),
				)
				.map((c) => c.name),
			['sshPassword'],
		);

		// Command mode WITH Enable Password shows sshPlusPassword
		assert.deepEqual(
			creds
				.filter((c) =>
					NodeHelpers.displayParameter(
						{ authentication: 'privateKey', resource: 'command', options: { enablePassword: true } },
						c,
						null,
						node.description,
					),
				)
				.map((c) => c.name),
			['sshPrivateKey', 'sshPlusPassword'],
		);

		// File (SFTP) mode hides sshPlusPassword even if enablePassword remained true
		assert.deepEqual(
			creds
				.filter((c) =>
					NodeHelpers.displayParameter(
						{ authentication: 'password', resource: 'file', options: { enablePassword: true } },
						c,
						null,
						node.description,
					),
				)
				.map((c) => c.name),
			['sshPassword'],
		);

		const optionsProp = node.description.properties.find((p) => p.name === 'options');
		assert.equal(optionsProp?.type, 'collection');
		assert.equal(optionsProp?.placeholder, 'Add option');
		const optionNames = ((optionsProp?.options as Array<{ name: string }>) ?? []).map((o) => o.name);
		for (const expectedOpt of [
			'enablePassword',
			'includeStderrOnError',
			'includeStdoutOnError',
			'commandTimeout',
			'connectionTimeout',
			'operationTimeout',
			'hostKeyFingerprint',
			'overwrite',
			'createDirectories',
			'atomic',
			'mode',
			'fileName',
			'recursive',
			'followSymlinks',
		]) {
			assert.ok(optionNames.includes(expectedOpt), `Missing option: ${expectedOpt}`);
		}

		const secretModeProp = node.description.properties.find((p) => p.name === 'secretMode');
		const secretOptions = secretModeProp?.options as
			| Array<{ name: string; value: string; description?: string }>
			| undefined;
		assert.deepEqual(
			secretOptions?.map((o) => ({ name: o.name, value: o.value })),
			[
				{ name: 'Stdin', value: 'stdin' },
				{ name: 'Env Variable', value: 'env' },
			],
		);
		assert.ok(secretOptions?.[0].description?.includes('<br>'));
		assert.ok(secretOptions?.[1].description?.includes('<br>'));

		// Regression: NodeHelpers.getNodeParameters must preserve secretMode ('stdin' and 'env')
		// even with Enable Password enabled inside the Options collection (n8n onlySimpleTypes pass).
		for (const mode of ['stdin', 'env'] as const) {
			const fakeNode = {
				typeVersion: 1,
				parameters: {
					authentication: 'password',
					resource: 'command',
					operation: 'execute',
					secretMode: mode,
					command: 'echo ok',
					options: { enablePassword: true },
				},
			};
			const resolved = NodeHelpers.getNodeParameters(
				node.description.properties,
				fakeNode.parameters,
				true,
				false,
				fakeNode,
				node.description,
			);
			assert.equal(resolved?.secretMode, mode, `secretMode "${mode}" must be preserved by n8n UI parameter resolution`);
			assert.deepEqual(
				NodeHelpers.getActiveCredentialTypes({ ...fakeNode, id: '1', name: 'SSH+', type: 'sshPlus', position: [0, 0] }, node.description),
				new Set(['sshPassword', 'sshPlusPassword']),
			);
		}
	});

	it('runs standard SSH command without SSH+ Password when Enable Password is off', async () => {
		const node = new SshWithSecretStdin();
		const ctx = createMockExecuteContext({
			parameters: {
				authentication: 'password',
				resource: 'command',
				operation: 'execute',
				command: 'printf "hello-no-secret"; printf "warn" >&2',
				cwd: workDir,
				options: {},
			},
			credentials: {
				sshPassword: {
					host: '127.0.0.1',
					port: sshServer.port,
					username: 'backupuser',
					password: 'SshLoginPass#99',
				},
			},
		});

		const output = await node.execute.call(ctx);
		assert.deepEqual(output[0][0].json, {
			exitCode: 0,
			stdout: 'hello-no-secret',
			stderr: 'warn',
		});
		const lastExec = sshServer.execLog.at(-1)!;
		assert.equal(lastExec.stdinReceived, '', 'Must not inject stdin when Enable Password is off');
	});

	it('creates an encrypted 7z archive when Enable Password is active and closes connection', async (t) => {
		if (!sevenZipPath) {
			t.skip('7z/7zz binary is not installed');
			return;
		}

		const photosDir = path.join(workDir, 'photos');
		fs.mkdirSync(photosDir, { recursive: true });
		fs.writeFileSync(path.join(photosDir, 'img1.txt'), 'photo-payload-one');
		fs.symlinkSync(path.join(photosDir, 'img1.txt'), path.join(photosDir, 'img1-link.txt'));

		const archivePath = path.join(workDir, 'backup-2026-11-29.7z');
		const testSecret = 'ArchiveSecret#2026!';

		const node = new SshWithSecretStdin();
		const ctx = createMockExecuteContext({
			parameters: {
				authentication: 'password',
				resource: 'command',
				operation: 'execute',
				options: {
					enablePassword: true,
					hostKeyFingerprint: sshServer.hostFingerprint,
				},
				command: `7z a -mx=3 -p -mhe=on -snl ${archivePath} ${photosDir}`,
				cwd: workDir,
			},
			credentials: {
				sshPassword: {
					host: '127.0.0.1',
					port: sshServer.port,
					username: 'backupuser',
					password: 'SshLoginPass#99',
				},
				sshPlusPassword: {
					value: testSecret,
				},
			},
		});

		const output = await node.execute.call(ctx);
		assert.equal(output[0].length, 1);
		assert.equal(output[0][0].json.exitCode, 0);
		assert.deepEqual(output[0][0].pairedItem, { item: 0 });
		assert.ok(!JSON.stringify(output).includes(testSecret));
		assert.ok(fs.existsSync(archivePath), 'Archive file should be created');

		const lastExec = sshServer.execLog.at(-1)!;
		assert.equal(lastExec.ptyRequested, false, 'Must not allocate a pseudo-terminal');
		assert.equal(lastExec.stdinReceived, `${testSecret}\n`, 'Must pass secret + single newline');
		assert.ok(!lastExec.command.includes(testSecret), 'Secret must not appear in command');

		await waitForDisconnect();
		assert.equal(sshServer.activeConnections, 0, 'SSH connection must be closed in finally');

		execFileSync(sevenZipPath, ['t', `-p${testSecret}`, archivePath], { stdio: 'pipe' });
		assert.throws(() => {
			execFileSync(sevenZipPath!, ['t', '-pWrongPassword!', archivePath], { stdio: 'pipe' });
		});
	});

	it('supports Private Key auth (with passphrase and single-line formatted key) and optional empty cwd', async () => {
		const singleLineKey = sshServer.clientPrivateKey.replace(/\n/g, '\\n');
		const testSecret = 'KeyAuthStdinSecret!1';
		const markerFile = path.join(workDir, 'key-auth-marker.txt');

		const node = new SshWithSecretStdin();
		const ctx = createMockExecuteContext({
			parameters: {
				authentication: 'privateKey',
				resource: 'command',
				operation: 'execute',
				options: {
					enablePassword: true,
					hostKeyFingerprint: sshServer.hostFingerprint,
				},
				command: `IFS= read -r pw; printf '%s' "$pw" | wc -c > ${markerFile}`,
				cwd: '',
			},
			credentials: {
				sshPrivateKey: {
					host: '127.0.0.1',
					port: sshServer.port,
					username: 'backupuser',
					privateKey: singleLineKey,
					passphrase: sshServer.clientPassphrase,
				},
				sshPlusPassword: {
					value: testSecret,
				},
			},
		});

		const output = await node.execute.call(ctx);
		assert.equal(output[0][0].json.exitCode, 0);
		assert.equal(fs.readFileSync(markerFile, 'utf8').trim(), String(testSecret.length));
	});

	it('hides stdout/stderr on error by default, and selectively reveals redacted stderr / stdout when enabled', async () => {
		const leakedSecret = 'DoNotLeakSecretValue#77';
		const baseCreds = {
			sshPassword: {
				host: '127.0.0.1',
				port: sshServer.port,
				username: 'backupuser',
				password: 'SshLoginPass#99',
			},
			sshPlusPassword: {
				value: leakedSecret,
			},
		};
		const cmd = 'IFS= read -r pw; echo "STDOUT:$pw"; echo "STDERR:$pw" >&2; exit 23';

		// 1. Default: neither stderr nor stdout in error
		const node = new SshWithSecretStdin();
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							authentication: 'password',
							resource: 'command',
							operation: 'execute',
							options: { enablePassword: true },
							command: cmd,
							cwd: '',
						},
						credentials: baseCreds,
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.equal(err.message, '[SSH-031] Remote SSH command failed with exit code 23.');
				return true;
			},
		);

		// 2. Include Stderr only
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							authentication: 'password',
							resource: 'command',
							operation: 'execute',
							options: { enablePassword: true, includeStderrOnError: true },
							command: cmd,
							cwd: '',
						},
						credentials: baseCreds,
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.equal(
					err.message,
					'[SSH-031] Remote SSH command failed with exit code 23.\nstderr:\nSTDERR:[REDACTED]',
				);
				assert.ok(!err.message.includes(leakedSecret));
				return true;
			},
		);

		// 3. Include Stdout only
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							authentication: 'password',
							resource: 'command',
							operation: 'execute',
							options: { enablePassword: true, includeStdoutOnError: true },
							command: cmd,
							cwd: '',
						},
						credentials: baseCreds,
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.equal(
					err.message,
					'[SSH-031] Remote SSH command failed with exit code 23.\nstdout:\nSTDOUT:[REDACTED]',
				);
				assert.ok(!err.message.includes(leakedSecret));
				return true;
			},
		);

		// 4. Both + continueOnFail
		const cofResult = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'command',
					operation: 'execute',
					options: {
						enablePassword: true,
						includeStderrOnError: true,
						includeStdoutOnError: true,
					},
					command: cmd,
					cwd: '',
				},
				credentials: baseCreds,
				continueOnFail: true,
			}),
		);
		assert.deepEqual(cofResult[0][0], {
			json: {
				error:
					'[SSH-031] Remote SSH command failed with exit code 23.\nstderr:\nSTDERR:[REDACTED]\nstdout:\nSTDOUT:[REDACTED]',
			},
			pairedItem: { item: 0 },
		});
		assert.ok(!JSON.stringify(cofResult).includes(leakedSecret));
	});

	it('requests termination on timeout and verifies the test server reaps its child', async () => {
		const node = new SshWithSecretStdin();
		const startedAt = Date.now();
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							authentication: 'password',
							resource: 'command',
							operation: 'execute',
							options: { commandTimeout: 0.2 },
							command: 'exec sleep 5',
							cwd: '',
						},
						credentials: {
							sshPassword: {
								host: '127.0.0.1',
								port: sshServer.port,
								username: 'backupuser',
								password: 'SshLoginPass#99',
							},
						},
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.match(err.message, /SSH-049.*timed out/i);
				return true;
			},
		);
		assert.ok(Date.now() - startedAt < 2500, 'Timeout should abort quickly before sleep 5 finishes');
		const timedOut = sshServer.execLog.at(-1)!;
		for (let n = 0; n < 40 && (!timedOut.stopped || sshServer.activeConnections); n++) {
			await new Promise((r) => setTimeout(r, 25));
		}
		assert.equal(timedOut.terminationRequested, true);
		assert.equal(timedOut.stopped, true);
		assert.equal(sshServer.activeConnections, 0);
	});

	it('rejects wrong Host Key Fingerprint before executing command or sending stdin', async () => {
		const execCountBefore = sshServer.execLog.length;
		const secret = 'NeverSentOverBadHostKey!';

		const node = new SshWithSecretStdin();
		const ctx = createMockExecuteContext({
			parameters: {
				authentication: 'password',
				resource: 'command',
				operation: 'execute',
				options: {
					enablePassword: true,
					hostKeyFingerprint: sshServer.wrongFingerprint,
				},
				command: 'echo should-not-run',
				cwd: '',
			},
			credentials: {
				sshPassword: {
					host: '127.0.0.1',
					port: sshServer.port,
					username: 'backupuser',
					password: 'SshLoginPass#99',
				},
				sshPlusPassword: {
					value: secret,
				},
			},
		});

		await assert.rejects(
			() => node.execute.call(ctx),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.match(err.message, /host key verification failed/i);
				assert.ok(!err.message.includes(secret));
				return true;
			},
		);
		assert.equal(sshServer.execLog.length, execCountBefore, 'Remote command must not execute');
	});

	it('rejects empty or multi-line Stdin Secret before attempting SSH connection', async () => {
		const connectionsBefore = sshServer.totalConnections;

		for (const badSecret of ['', '   ', 'line1\nline2', 'line1\r\nline2']) {
			const node = new SshWithSecretStdin();
			const ctx = createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'command',
					operation: 'execute',
					options: {
						enablePassword: true,
						hostKeyFingerprint: sshServer.hostFingerprint,
					},
					command: 'echo should-not-connect',
					cwd: '',
				},
				credentials: {
					sshPassword: {
						host: '127.0.0.1',
						port: sshServer.port,
						username: 'backupuser',
						password: 'SshLoginPass#99',
					},
					sshPlusPassword: {
						value: badSecret,
					},
				},
			});

			await assert.rejects(
				() => node.execute.call(ctx),
				(err: unknown) => {
					assert.ok(err instanceof NodeOperationError);
					assert.ok(!err.message.includes('line1'));
					assert.ok(!err.message.includes('line2'));
					return true;
				},
			);
		}

		assert.equal(sshServer.totalConnections, connectionsBefore, 'Must not connect when secret is invalid');
	});

	it('fails safely if the SSH connection drops before returning an exit status', async () => {
		sshServer.dropOnNextExec = true;
		const secret = 'DropTestSecret#55';

		const node = new SshWithSecretStdin();
		const ctx = createMockExecuteContext({
			parameters: {
				authentication: 'password',
				resource: 'command',
				operation: 'execute',
				options: {
					enablePassword: true,
					hostKeyFingerprint: sshServer.hostFingerprint,
				},
				command: 'sleep 1',
				cwd: '',
			},
			credentials: {
				sshPassword: {
					host: '127.0.0.1',
					port: sshServer.port,
					username: 'backupuser',
					password: 'SshLoginPass#99',
				},
				sshPlusPassword: {
					value: secret,
				},
			},
		});

		await assert.rejects(
			() => node.execute.call(ctx),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.ok(!err.message.includes(secret));
				assert.match(err.message, /SSH-050/);
				return true;
			},
		);

		await waitForDisconnect();
		assert.equal(sshServer.activeConnections, 0);
	});

	it('exports $SSH_SECRET in env mode, returns stdout/stderr, and redacts raw and base64 secrets', async () => {
		const secret = 'admin:StrongCalDav#99';
		const b64 = Buffer.from(secret, 'utf8').toString('base64');
		const node = new SshWithSecretStdin();

		const ctx = createMockExecuteContext({
			parameters: {
				authentication: 'password',
				resource: 'command',
				operation: 'execute',
				options: { enablePassword: true },
				secretMode: 'env',
				command: `printf '<d:multistatus><href>/dav.php/calendars/admin/1</href><raw>%s</raw><b64>%s</b64></d:multistatus>' "$SSH_SECRET" "${b64}"
printf 'debug %s' "${secret.split(':')[1]}" >&2`,
				cwd: '',
			},
			credentials: {
				sshPassword: {
					host: '127.0.0.1',
					port: sshServer.port,
					username: 'backupuser',
					password: 'SshLoginPass#99',
				},
				sshPlusPassword: {
					value: secret,
				},
			},
		});

		const output = await node.execute.call(ctx);
		const item = output[0][0].json;
		assert.equal(item.exitCode, 0);
		assert.equal(
			item.stdout,
			'<d:multistatus><href>/dav.php/calendars/admin/1</href><raw>[REDACTED]</raw><b64>[REDACTED]</b64></d:multistatus>',
		);
		assert.equal(item.stderr, 'debug [REDACTED]');
		assert.ok(!JSON.stringify(output).includes(secret));
		assert.ok(!JSON.stringify(output).includes('StrongCalDav#99'));
		assert.ok(!JSON.stringify(output).includes(b64));
	});

	it('supports full SFTP File operations (createDirectory, upload binary/text, atomic, mode, overwrite, list, download, rename, delete) without SSH+ Password', async () => {
		const node = new SshWithSecretStdin();
		const baseCreds = {
			sshPassword: {
				host: '127.0.0.1',
				port: sshServer.port,
				username: 'backupuser',
				password: 'SshLoginPass#99',
			},
		};

		// 1. Create Directory recursively with mode
		const mkdirRes = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'createDirectory',
					path: '/nested/sub/dir',
					options: { createDirectories: true, mode: '0750' },
				},
				credentials: baseCreds,
			}),
		);
		assert.deepEqual(mkdirRes[0][0].json, { created: true, path: '/nested/sub/dir' });
		assert.ok(fs.statSync(path.join(sftpRoot, 'nested/sub/dir')).isDirectory());

		// 2. Upload binary data (via stream ID) into directory with atomic + mode
		const binaryPayload = Buffer.from('binary-backup-payload-\x00\x01\x02', 'utf8');
		const binaryMap = new Map<string, Buffer>([['bin-1', binaryPayload]]);
		const uploadBinRes = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'upload',
					binaryData: true,
					binaryPropertyName: 'archive',
					path: '/nested/sub/dir/',
					options: { atomic: true, mode: '0640', overwrite: true },
				},
				credentials: baseCreds,
				inputItems: [
					{
						json: {},
						binary: {
							archive: {
								data: '',
								id: 'bin-1',
								fileName: 'photo.bin',
								mimeType: 'application/octet-stream',
							},
						},
					},
				],
				binaryBuffers: binaryMap,
			}),
		);
		assert.deepEqual(uploadBinRes[0][0].json, {
			uploaded: true,
			path: '/nested/sub/dir/photo.bin',
			size: binaryPayload.length,
		});
		const uploadedLocal = path.join(sftpRoot, 'nested/sub/dir/photo.bin');
		assert.deepEqual(fs.readFileSync(uploadedLocal), binaryPayload);
		assert.equal(fs.statSync(uploadedLocal).mode & 0o777, 0o640);

		// 3. Upload text content, and verify overwrite: false rejects existing target
		await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'upload',
					binaryData: false,
					fileContent: 'hello-text-content',
					path: '/nested/notes.txt',
					options: {},
				},
				credentials: baseCreds,
			}),
		);
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							authentication: 'password',
							resource: 'file',
							operation: 'upload',
							binaryData: false,
							fileContent: 'should-fail',
							path: '/nested/notes.txt',
							options: { overwrite: false },
						},
						credentials: baseCreds,
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.match(err.message, /already exists/i);
				return true;
			},
		);

		// 4. Download file into binary output with custom File Name
		const downloadRes = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'download',
					path: '/nested/sub/dir/photo.bin',
					binaryPropertyName: 'downloadedFile',
					options: { fileName: 'custom-photo.bin' },
				},
				credentials: baseCreds,
			}),
		);
		assert.deepEqual(downloadRes[0][0].json, {
			downloaded: true,
			path: '/nested/sub/dir/photo.bin',
			fileName: 'custom-photo.bin',
			size: binaryPayload.length,
		});
		const downloadedBin = downloadRes[0][0].binary?.downloadedFile;
		assert.ok(downloadedBin);
		assert.equal(downloadedBin.fileName, 'custom-photo.bin');
		assert.deepEqual(Buffer.from(downloadedBin.data, 'base64'), binaryPayload);

		// 5. List recursively
		const listRes = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'list',
					path: '/nested',
					options: { recursive: true },
				},
				credentials: baseCreds,
			}),
		);
		const listedPaths = listRes[0].map((item) => item.json.path);
		assert.deepEqual(listedPaths, [
			'/nested/notes.txt',
			'/nested/sub',
			'/nested/sub/dir',
			'/nested/sub/dir/photo.bin',
		]);

		// 6. Rename / Move
		const renameRes = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'rename',
					oldPath: '/nested/notes.txt',
					newPath: '/nested/notes-moved.txt',
					options: { overwrite: true },
				},
				credentials: baseCreds,
			}),
		);
		assert.deepEqual(renameRes[0][0].json, {
			renamed: true,
			oldPath: '/nested/notes.txt',
			newPath: '/nested/notes-moved.txt',
		});
		assert.equal(fs.existsSync(path.join(sftpRoot, 'nested/notes.txt')), false);
		assert.equal(fs.readFileSync(path.join(sftpRoot, 'nested/notes-moved.txt'), 'utf8'), 'hello-text-content');

		// 7. Delete file and recursive directory
		const delFileRes = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'delete',
					path: '/nested/notes-moved.txt',
					options: {},
				},
				credentials: baseCreds,
			}),
		);
		assert.deepEqual(delFileRes[0][0].json, {
			deleted: true,
			path: '/nested/notes-moved.txt',
			type: 'file',
		});

		const delDirRes = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'delete',
					path: '/nested',
					options: { recursive: true },
				},
				credentials: baseCreds,
			}),
		);
		assert.deepEqual(delDirRes[0][0].json, {
			deleted: true,
			path: '/nested',
			type: 'directory',
		});
		assert.equal(fs.existsSync(path.join(sftpRoot, 'nested')), false);

		// 8. SFTP Operation Timeout
		sshServer.sftpDelayMs = 200;
		try {
			await assert.rejects(
				() =>
					node.execute.call(
						createMockExecuteContext({
							parameters: {
								authentication: 'password',
								resource: 'file',
								operation: 'list',
								path: '/',
								options: { operationTimeout: 0.03 },
							},
							credentials: baseCreds,
						}),
					),
				(err: unknown) => {
					assert.ok(err instanceof NodeOperationError);
					assert.match(err.message, /timed out/i);
					return true;
				},
			);
		} finally {
			sshServer.sftpDelayMs = 0;
		}

		await waitForDisconnect();
		assert.equal(sshServer.activeConnections, 0);
	});

	it('resolves login and stdin credentials per item and continues after unavailable credentials', async () => {
		const sshPassword = { host: '127.0.0.1', port: sshServer.port, username: 'backupuser', password: 'SshLoginPass#99' };
		const before = sshServer.execLog.length;
		const node = new SshWithSecretStdin();
		const ctx = createMockExecuteContext({
			parameters: { authentication: 'password', command: 'cat', options: { enablePassword: true } },
			inputItems: Array.from({ length: 4 }, () => ({ json: {} })),
			credentials: {},
			itemCredentials: [
				{ sshPassword, sshPlusPassword: { value: 'sample-A' } },
				{},
				{ sshPassword, sshPlusPassword: { value: 'sample-B' } },
				{ sshPassword: { ...sshPassword, password: 'wrong' }, sshPlusPassword: { value: 'sample-C' } },
			],
			continueOnFail: true,
		});
		const [items] = await node.execute.call(ctx);
		assert.equal(items.length, 4);
		assert.deepEqual(sshServer.execLog.slice(before).map((e) => e.stdinReceived), ['sample-A\n', 'sample-B\n']);
		assert.equal(items[0].json.stdout, '[REDACTED]');
		assert.match(String(items[1].json.error), /SSH-034/);
		assert.deepEqual(items[1].pairedItem, { item: 1 });
		assert.equal(items[2].json.stdout, '[REDACTED]');
		assert.match(String(items[3].json.error), /SSH-036/);
	});

	it('cancels the active command and never starts the next item, even with Continue On Fail', async () => {
		const before = sshServer.execLog.length;
		const controller = new AbortController();
		const ctx = createMockExecuteContext({
			parameters: { authentication: 'password', command: 'exec sleep 5' },
			inputItems: [{ json: {} }, { json: {} }],
			credentials: {
				sshPassword: { host: '127.0.0.1', port: sshServer.port, username: 'backupuser', password: 'SshLoginPass#99' },
			},
			signal: controller.signal,
			continueOnFail: true,
		});
		const execution = new SshWithSecretStdin().execute.call(ctx);
		const rejection = assert.rejects(execution, /SSH-051/);
		for (let n = 0; n < 100 && sshServer.execLog.length === before; n++) {
			await new Promise((r) => setTimeout(r, 20));
		}
		controller.abort();
		await rejection;
		assert.equal(sshServer.execLog.length, before + 1);
	});

	it('times out SFTP opening and closes a late channel without starting an operation', async (t) => {
		let ended = false;
		t.mock.method(NodeSSH.prototype, 'requestSFTP', async () => {
			await new Promise((resolve) => setTimeout(resolve, 75));
			return { end: () => { ended = true; } } as unknown as SFTPWrapper;
		});
		const ctx = createMockExecuteContext({
			parameters: { authentication: 'password', resource: 'file', operation: 'list', path: '/', options: { operationTimeout: 0.01 } },
			credentials: {
				sshPassword: { host: '127.0.0.1', port: sshServer.port, username: 'backupuser', password: 'SshLoginPass#99' },
			},
		});
		await assert.rejects(new SshWithSecretStdin().execute.call(ctx), /SSH-008/);
		await new Promise((resolve) => setTimeout(resolve, 100));
		assert.ok(ended);
	});

	it('cancels a stalled SFTP open even with the operation timeout off', async (t) => {
		const controller = new AbortController();
		t.mock.method(NodeSSH.prototype, 'requestSFTP', () => {
			queueMicrotask(() => controller.abort());
			return new Promise(() => {});
		});
		const ctx = createMockExecuteContext({
			parameters: { authentication: 'password', resource: 'file', operation: 'list', path: '/', options: { operationTimeout: 0 } },
			credentials: {
				sshPassword: { host: '127.0.0.1', port: sshServer.port, username: 'backupuser', password: 'SshLoginPass#99' },
			},
			signal: controller.signal,
		});
		await assert.rejects(new SshWithSecretStdin().execute.call(ctx), /SSH-051/);
	});

	it('returns a large directory without spreading the results into call arguments', async (t) => {
		const count = 150_000;
		t.mock.method(NodeSSH.prototype, 'requestSFTP', async () => ({
			end() {},
			once() {},
			readdir(_path: string, cb: Function) {
				cb(null, Array.from({ length: count }, (_, i) => ({
					filename: String(i).padStart(6, '0'), attrs: { mode: 0o100600 },
				})));
			},
		}));
		const ctx = createMockExecuteContext({
			parameters: { authentication: 'password', resource: 'file', operation: 'list', path: '/' },
			credentials: {
				sshPassword: { host: '127.0.0.1', port: sshServer.port, username: 'backupuser', password: 'SshLoginPass#99' },
			},
		});
		const [items] = await new SshWithSecretStdin().execute.call(ctx);
		assert.equal(items.length, count);
		assert.equal(items.at(-1)?.json.name, '149999');
	});

	it('uses safe schema defaults, reuses SSH/SFTP connections across items, and leaves no active connections', async () => {
		const node = new SshWithSecretStdin();
		const cwdProp = node.description.properties.find((p) => p.name === 'cwd');
		assert.equal(cwdProp?.default, '');
		const optionsProp = node.description.properties.find((p) => p.name === 'options');
		const recursiveOpt = (optionsProp?.options as Array<{ name: string; default?: unknown }>).find(
			(o) => o.name === 'recursive',
		);
		assert.equal(recursiveOpt?.default, false);

		const creds = {
			sshPassword: {
				host: '127.0.0.1',
				port: sshServer.port,
				username: 'backupuser',
				password: 'SshLoginPass#99',
			},
		};

		const beforeCmdConns = sshServer.totalConnections;
		const cmdOut = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'command',
					operation: 'execute',
					command: 'echo item-run',
					options: {},
				},
				credentials: creds,
				inputItems: [{ json: { idx: 1 } }, { json: { idx: 2 } }, { json: { idx: 3 } }],
			}),
		);
		assert.equal(cmdOut[0].length, 3);
		assert.equal(sshServer.totalConnections - beforeCmdConns, 1);
		await waitForDisconnect();
		assert.equal(sshServer.activeConnections, 0);

		const beforeSftpConns = sshServer.totalConnections;
		const uploadOut = await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'upload',
					binaryData: false,
					fileContent: 'reused-sftp-content',
					path: '/reused/item.txt',
					options: { overwrite: true, createDirectories: true },
				},
				credentials: creds,
				inputItems: [{ json: { idx: 1 } }, { json: { idx: 2 } }],
			}),
		);
		assert.equal(uploadOut[0].length, 2);
		assert.equal(fs.statSync(path.join(sftpRoot, 'reused/item.txt')).mode & 0o777, 0o600);
		assert.equal(sshServer.totalConnections - beforeSftpConns, 1);
		await waitForDisconnect();
		assert.equal(sshServer.activeConnections, 0);

		// Non-recursive delete (default options: {}) refuses to delete non-empty directory
		await assert.rejects(
			() =>
				node.execute.call(
					createMockExecuteContext({
						parameters: {
							authentication: 'password',
							resource: 'file',
							operation: 'delete',
							path: '/reused',
							options: {},
						},
						credentials: creds,
					}),
				),
			(err: unknown) => {
				assert.ok(err instanceof NodeOperationError);
				assert.match(err.message, /\[SSH-039\]/);
				return true;
			},
		);
		assert.equal(fs.existsSync(path.join(sftpRoot, 'reused/item.txt')), true);

		// Cleanup with explicit recursive: true
		await node.execute.call(
			createMockExecuteContext({
				parameters: {
					authentication: 'password',
					resource: 'file',
					operation: 'delete',
					path: '/reused',
					options: { recursive: true },
				},
				credentials: creds,
			}),
		);
		assert.equal(fs.existsSync(path.join(sftpRoot, 'reused')), false);
		await waitForDisconnect();
		assert.equal(sshServer.activeConnections, 0);
	});
});
