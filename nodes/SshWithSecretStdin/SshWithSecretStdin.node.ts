import { credentialName, displayName, nodeName } from '../identity';
import { NodeFailure, formatFailure } from './errors';
import * as path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import type { Readable } from 'node:stream';
import type {
	IExecuteFunctions,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
} from 'n8n-workflow';
import { NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';
import type { SSHExecCommandOptions } from 'node-ssh';
import { NodeSSH } from 'node-ssh';
import type { SFTPWrapper } from 'ssh2';
import {
	normalizeRemotePath,
	parseOptionalOctalMode,
	resolveUploadTargetPath,
	sftpCreateDirectory,
	sftpDeletePath,
	sftpListEntries,
	sftpRenamePath,
	sftpStatOptional,
	sftpUploadContent,
} from './sftpHelpers';
import {
	buildRemoteCommand,
	buildRemoteCommandErrorMessage,
	buildSshConnectConfig,
	executeBoundedCommand,
	expandSecretsForRedaction,
	parseOptionalSha256Fingerprint,
	parseOptionalTimeoutSeconds,
	redactSecrets,
	sanitizeErrorMessage,
	validateStdinSecret,
	withOperationTimeout,
} from './sshSecretHelpers';

const COMMAND_OPERATIONS = new Set(['execute']);
const FILE_OPERATIONS = new Set([
	'upload',
	'download',
	'list',
	'delete',
	'rename',
	'createDirectory',
]);

/**
 * n8n node "SSH+" supporting SSH command execution (with optional secret
 * injection via stdin or `$SSH_SECRET` and automatic secret redaction) and
 * full SFTP file operations.
 */
export class SshWithSecretStdin implements INodeType {
	description: INodeTypeDescription = {
		displayName,
		name: nodeName,
		icon: 'file:sshWithSecretStdin.svg',
		group: ['input'],
		version: 1,
		subtitle: '={{$parameter["operation"] + ": " + $parameter["resource"]}}',
		description:
			'Execute SSH commands (with optional stdin / $SSH_SECRET secret injection) and manage files over SFTP',
		defaults: {
			name: displayName,
		},
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		credentials: [
			{
				name: 'sshPassword',
				required: true,
				displayName: 'Credential',
				displayOptions: {
					hide: {
						authentication: ['privateKey'],
					},
				},
			},
			{
				name: 'sshPrivateKey',
				required: true,
				displayName: 'Credential',
				displayOptions: {
					hide: {
						authentication: ['password'],
					},
				},
			},
			{
				name: credentialName,
				required: true,
				displayName: 'Password',
				displayOptions: {
					show: {
						resource: ['command'],
						'options.enablePassword': [true],
					},
				},
			},
		],
		properties: [
			{
				displayName: 'SSH Authentication',
				name: 'authentication',
				type: 'options',
				noDataExpression: true,
				options: [
					{
						name: 'Password',
						value: 'password',
					},
					{
						name: 'Private Key',
						value: 'privateKey',
					},
				],
				default: 'password',
			},
			{
				displayName: 'Resource',
				name: 'resource',
				type: 'options',
				noDataExpression: true,
				options: [
					{
						name: 'Command',
						value: 'command',
					},
					{
						name: 'File',
						value: 'file',
					},
				],
				default: 'command',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: {
					show: {
						resource: ['command'],
					},
				},
				options: [
					{
						name: 'Execute',
						value: 'execute',
						description: 'Execute a command on the remote server without a pseudo-terminal',
						action: 'Execute a command',
					},
				],
				default: 'execute',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: {
					show: {
						resource: ['file'],
					},
				},
				options: [
					{
						name: 'Create Directory',
						value: 'createDirectory',
						description: 'Create a directory on the remote server via SFTP',
						action: 'Create a directory',
					},
					{
						name: 'Delete',
						value: 'delete',
						description: 'Delete a file or directory on the remote server via SFTP',
						action: 'Delete a file or directory',
					},
					{
						name: 'Download',
						value: 'download',
						description: 'Download a file from the remote server via SFTP',
						action: 'Download a file',
					},
					{
						name: 'List',
						value: 'list',
						description: 'List files and directories on the remote server via SFTP',
						action: 'List directory contents',
					},
					{
						name: 'Rename / Move',
						value: 'rename',
						description: 'Rename or move a file or directory on the remote server via SFTP',
						action: 'Rename or move a file',
					},
					{
						name: 'Upload',
						value: 'upload',
						description: 'Upload a file or text content to the remote server via SFTP',
						action: 'Upload a file',
					},
				],
				default: 'upload',
			},
			// ----- Command parameters -----
			{
				displayName: 'Pass Secret As',
				name: 'secretMode',
				type: 'options',
				noDataExpression: true,
				displayOptions: {
					show: {
						resource: ['command'],
						operation: ['execute'],
					},
				},
				options: [
					{
						name: 'Stdin',
						value: 'stdin',
						description:
							'Pass Value + newline directly to command stdin<br>(e.g. 7z a -p, docker login --password-stdin, sudo -S)',
					},
					{
						name: 'Env Variable',
						value: 'env',
						description:
							'Export Value as $SSH_SECRET for the command<br>(e.g. curl -u "$SSH_SECRET" ...)',
					},
				],
				default: 'stdin',
				description: 'How to pass the secret when Options → Enable Password is enabled',
			},
			{
				displayName: 'Command',
				name: 'command',
				type: 'string',
				typeOptions: {
					rows: 4,
				},
				displayOptions: {
					show: {
						resource: ['command'],
						operation: ['execute'],
					},
				},
				default: '',
				required: true,
				description:
					'Command to execute on the remote SSH server without a pseudo-terminal. Supports n8n expressions.',
			},
			{
				displayName: 'Working Directory',
				name: 'cwd',
				type: 'string',
				displayOptions: {
					show: {
						resource: ['command'],
						operation: ['execute'],
					},
				},
				default: '',
				required: false,
				description: 'Optional working directory on the remote server (defaults to the user home directory)',
			},
			// ----- File (SFTP) parameters -----
			{
				displayName: 'Binary File',
				name: 'binaryData',
				type: 'boolean',
				displayOptions: {
					show: {
						resource: ['file'],
						operation: ['upload'],
					},
				},
				default: true,
				description: 'Whether to upload binary data from an input field instead of text content',
			},
			{
				displayName: 'Input Binary Field',
				name: 'binaryPropertyName',
				type: 'string',
				displayOptions: {
					show: {
						resource: ['file'],
						operation: ['upload'],
						binaryData: [true],
					},
				},
				default: 'data',
				required: true,
				description: 'Name of the binary property containing the file to upload',
			},
			{
				displayName: 'File Content',
				name: 'fileContent',
				type: 'string',
				typeOptions: {
					rows: 4,
				},
				displayOptions: {
					show: {
						resource: ['file'],
						operation: ['upload'],
						binaryData: [false],
					},
				},
				default: '',
				required: true,
				description: 'UTF-8 text content to write to the remote file',
			},
			{
				displayName: 'Remote Path',
				name: 'path',
				type: 'string',
				displayOptions: {
					show: {
						resource: ['file'],
						operation: ['upload', 'download', 'delete', 'createDirectory'],
					},
				},
				default: '',
				required: true,
				placeholder: '/path/to/remote/file',
				description: 'Target path on the remote server',
			},
			{
				displayName: 'Remote Path',
				name: 'path',
				type: 'string',
				displayOptions: {
					show: {
						resource: ['file'],
						operation: ['list'],
					},
				},
				default: '/',
				required: true,
				placeholder: '/path/to/directory',
				description: 'Directory path on the remote server to list',
			},
			{
				displayName: 'Put Output File in Field',
				name: 'binaryPropertyName',
				type: 'string',
				displayOptions: {
					show: {
						resource: ['file'],
						operation: ['download'],
					},
				},
				default: 'data',
				required: true,
				description: 'Name of the binary property to store the downloaded file in',
			},
			{
				displayName: 'Old Path',
				name: 'oldPath',
				type: 'string',
				displayOptions: {
					show: {
						resource: ['file'],
						operation: ['rename'],
					},
				},
				default: '',
				required: true,
				placeholder: '/path/to/old-name',
				description: 'Current path of the remote file or directory',
			},
			{
				displayName: 'New Path',
				name: 'newPath',
				type: 'string',
				displayOptions: {
					show: {
						resource: ['file'],
						operation: ['rename'],
					},
				},
				default: '',
				required: true,
				placeholder: '/path/to/new-name',
				description: 'New path for the remote file or directory',
			},
			// ----- Options -----
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add option',
				default: {},
				options: [
					{
						displayName: 'Atomic Upload',
						name: 'atomic',
						type: 'boolean',
						displayOptions: {
							show: {
								'/resource': ['file'],
								'/operation': ['upload'],
							},
						},
						default: true,
						description:
							'Whether to upload to a hidden temporary file first and atomically rename on completion',
					},
					{
						displayName: 'Command Timeout (Seconds)',
						name: 'commandTimeout',
						type: 'number',
						typeOptions: {
							minValue: 0,
						},
						displayOptions: {
							show: {
								'/resource': ['command'],
							},
						},
						default: 60,
						description:
							'Maximum time in seconds to wait for the remote command to complete (0 disables timeout)',
					},
					{
						displayName: 'Connection Timeout (Seconds)',
						name: 'connectionTimeout',
						type: 'number',
						typeOptions: {
							minValue: 0,
						},
						default: 20,
						description:
							'Maximum time in seconds to wait for the SSH connection handshake (0 uses ssh2 default)',
					},
					{
						displayName: 'Create Intermediate Directories',
						name: 'createDirectories',
						type: 'boolean',
						displayOptions: {
							show: {
								'/resource': ['file'],
								'/operation': ['upload', 'createDirectory'],
							},
						},
						default: true,
						description: 'Whether to create missing parent directories automatically (mkdir -p)',
					},
					{
						displayName: 'Enable Password',
						name: 'enablePassword',
						type: 'boolean',
						displayOptions: {
							show: {
								'/resource': ['command'],
							},
						},
						default: true,
						description:
							'Whether to enable the SSH+ Password credential and inject it via stdin or $SSH_SECRET',
					},
					{
						displayName: 'File Mode (Permissions)',
						name: 'mode',
						type: 'string',
						displayOptions: {
							show: {
								'/resource': ['file'],
								'/operation': ['upload', 'createDirectory'],
							},
						},
						default: '',
						placeholder: '0644',
						description: 'Optional octal POSIX permissions to set on the created file or directory',
					},
					{
						displayName: 'File Name',
						name: 'fileName',
						type: 'string',
						displayOptions: {
							show: {
								'/resource': ['file'],
								'/operation': ['upload', 'download'],
							},
						},
						default: '',
						description:
							'Override file name in output binary data (Download) or target file name when Remote Path ends with "/" (Upload)',
					},
					{
						displayName: 'Follow Symlinks',
						name: 'followSymlinks',
						type: 'boolean',
						displayOptions: {
							show: {
								'/resource': ['file'],
								'/operation': ['list'],
							},
						},
						default: false,
						description: 'Whether to resolve symbolic links using stat instead of lstat when listing',
					},
					{
						displayName: 'Host Key Fingerprint',
						name: 'hostKeyFingerprint',
						type: 'string',
						default: '',
						placeholder: 'SHA256:',
						description:
							'Optional expected SHA-256 fingerprint of the SSH server host key (e.g. from ssh-keygen -l -E sha256). Leave empty to skip host key verification.',
					},
					{
						displayName: 'Include Stderr on Error',
						name: 'includeStderrOnError',
						type: 'boolean',
						displayOptions: {
							show: {
								'/resource': ['command'],
							},
						},
						default: true,
						description:
							'Whether to include redacted stderr output in the error message when the command fails (disabled unless added)',
					},
					{
						displayName: 'Include Stdout on Error',
						name: 'includeStdoutOnError',
						type: 'boolean',
						displayOptions: {
							show: {
								'/resource': ['command'],
							},
						},
						default: true,
						description:
							'Whether to include redacted stdout output in the error message when the command fails (disabled unless added)',
					},
					{
						displayName: 'Operation Timeout (Seconds)',
						name: 'operationTimeout',
						type: 'number',
						typeOptions: {
							minValue: 0,
						},
						displayOptions: {
							show: {
								'/resource': ['file'],
							},
						},
						default: 60,
						description:
							'Maximum time in seconds to wait for the SFTP operation to finish (0 disables timeout)',
					},
					{
						displayName: 'Overwrite',
						name: 'overwrite',
						type: 'boolean',
						displayOptions: {
							show: {
								'/resource': ['file'],
								'/operation': ['upload', 'rename'],
							},
						},
						default: true,
						description: 'Whether to overwrite an existing destination file',
					},
					{
						displayName: 'Recursive',
						name: 'recursive',
						type: 'boolean',
						displayOptions: {
							show: {
								'/resource': ['file'],
								'/operation': ['list', 'delete'],
							},
						},
						default: false,
						description:
							'Whether to list subdirectories recursively (List) or delete non-empty directories recursively (Delete)',
					},
				],
			},
		],
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const items = this.getInputData();
		if (items.length === 0) {
			return [[]];
		}

		const authentication = this.getNodeParameter('authentication', 0) as string;
		if (authentication !== 'password' && authentication !== 'privateKey') {
			throw new NodeOperationError(this.getNode(), '[SSH-014] Invalid SSH Authentication method.');
		}

		const resource = this.getNodeParameter('resource', 0, 'command') as string;
		if (resource !== 'command' && resource !== 'file') {
			throw new NodeOperationError(this.getNode(), '[SSH-015] Invalid Resource.');
		}

		const sshCredentialName = authentication === 'password' ? 'sshPassword' : 'sshPrivateKey';
		const signal = this.getExecutionCancelSignal?.();
		const checkCancellation = () => {
			if (signal?.aborted) throw new NodeOperationError(this.getNode(), '[SSH-051] Execution cancelled.');
		};

		const returnItems: INodeExecutionData[] = [];
		let ssh: NodeSSH | undefined;
		let sftp: SFTPWrapper | undefined;
		let activeConnKey: unknown[] | undefined;

		const closeConnections = (): void => {
			if (sftp) {
				try {
					sftp.end();
				} catch {
					// Ignore cleanup error if connection already closed
				}
				sftp = undefined;
			}
			if (ssh) {
				try {
					ssh.dispose();
				} catch {
					// Ignore dispose error
				}
				ssh = undefined;
			}
			activeConnKey = undefined;
		};

		const ensureConnected = async (
			connKey: unknown[],
			connectConfig: Parameters<NodeSSH['connect']>[0],
			onPhase: (code: string) => void,
		): Promise<NodeSSH> => {
			checkCancellation();
			if (ssh && isDeepStrictEqual(activeConnKey, connKey) && ssh.isConnected()) {
				return ssh;
			}
			closeConnections();
			const nextSsh = new NodeSSH();
			onPhase('SSH-036');
			ssh = nextSsh;
			await nextSsh.connect(connectConfig);
			checkCancellation();
			activeConnKey = connKey;
			return nextSsh;
		};

		// Let node-ssh send the command's termination signal before closing its transport.
		const cancel = () => queueMicrotask(closeConnections);
		signal?.addEventListener('abort', cancel, { once: true });
		try {
			for (let i = 0; i < items.length; i++) {
				checkCancellation();
				let hostKeyMismatch = false;
				let failureCode = 'SSH-040';
				let activeSecrets: string[] = [];

				try {
					const sshCredentials = await this.getCredentials(sshCredentialName, i).catch(() => {
						throw new NodeFailure('SSH-034', 'Could not load the SSH credential.');
					});
					activeSecrets = expandSecretsForRedaction(undefined, sshCredentials);
					const rawFingerprint = this.getNodeParameter('options.hostKeyFingerprint', i, '');
					const expectedHostDigest = parseOptionalSha256Fingerprint(rawFingerprint);
					const readyTimeoutMs = parseOptionalTimeoutSeconds(
						this.getNodeParameter('options.connectionTimeout', i, 20),
						'Connection Timeout (Seconds)',
					);
					const connKey = [
						expectedHostDigest, readyTimeoutMs, sshCredentials.host, sshCredentials.port,
						sshCredentials.username, sshCredentials.password, sshCredentials.privateKey, sshCredentials.passphrase,
					];

					if (resource === 'command') {
						const operation = this.getNodeParameter('operation', i, 'execute') as string;
						if (!COMMAND_OPERATIONS.has(operation)) {
							throw new NodeFailure('SSH-016', 'Invalid Command operation.');
						}

						const enablePassword = Boolean(
							this.getNodeParameter('options.enablePassword', i, false),
						);
						let stdinSecret: string | undefined;
						if (enablePassword) {
							const stdinCredentials = await this.getCredentials(credentialName, i).catch(() => {
								throw new NodeFailure('SSH-035', 'Could not load the SSH+ Password credential.');
							});
							activeSecrets = expandSecretsForRedaction(stdinCredentials.value, sshCredentials);
							stdinSecret = validateStdinSecret(stdinCredentials.value);
						}

						const command = this.getNodeParameter('command', i) as string;
						if (typeof command !== 'string' || command.trim().length === 0) {
							throw new NodeFailure('SSH-017', 'Command must not be empty.');
						}

						const rawCwd = this.getNodeParameter('cwd', i, '') as string;
						const cwd =
							typeof rawCwd === 'string' && rawCwd.trim().length > 0 ? rawCwd.trim() : undefined;

						const secretMode = enablePassword
							? (this.getNodeParameter('secretMode', i, 'stdin') as string)
							: 'stdin';
						if (secretMode !== 'stdin' && secretMode !== 'env') {
							throw new NodeFailure('SSH-018', 'Invalid "Pass Secret As" mode.');
						}

						const commandTimeoutMs = parseOptionalTimeoutSeconds(
							this.getNodeParameter('options.commandTimeout', i, 60),
							'Command Timeout (Seconds)',
						);
						const includeStderrOnError = Boolean(
							this.getNodeParameter('options.includeStderrOnError', i, false),
						);
						const includeStdoutOnError = Boolean(
							this.getNodeParameter('options.includeStdoutOnError', i, false),
						);

						const connectConfig = buildSshConnectConfig({
							authentication,
							credentials: sshCredentials,
							expectedHostDigest,
							readyTimeoutMs,
							onHostKeyMismatch: () => {
								hostKeyMismatch = true;
							},
						});

						const activeSsh = await ensureConnected(connKey, connectConfig, (code) => {
							failureCode = code;
						});

						const execOptions: SSHExecCommandOptions = { signal };
						if (stdinSecret !== undefined) {
							execOptions.stdin = `${stdinSecret}\n`;
						}
						if (cwd !== undefined) {
							execOptions.cwd = cwd;
						}
						if (commandTimeoutMs !== undefined) {
							execOptions.timeout = commandTimeoutMs;
						}

						const remoteCommand =
							stdinSecret !== undefined
								? buildRemoteCommand(command, secretMode as 'stdin' | 'env')
								: command;
						failureCode = 'SSH-037';
						const result = await executeBoundedCommand(activeSsh, remoteCommand, execOptions);
						checkCancellation();

						if (result.code !== 0) {
							throw new NodeFailure(
								result.signal ? 'SSH-032' : result.code === null ? 'SSH-050' : 'SSH-031',
								buildRemoteCommandErrorMessage(result.code, result.signal, {
									stdout: result.stdout,
									stderr: result.stderr,
									includeStdout: includeStdoutOnError,
									includeStderr: includeStderrOnError,
									secrets: activeSecrets,
								}),
							);
						}

						returnItems.push({
							json: {
								exitCode: 0,
								stdout: redactSecrets(result.stdout, activeSecrets).trim(),
								stderr: redactSecrets(result.stderr, activeSecrets).trim(),
							},
							pairedItem: {
								item: i,
							},
						});
					} else {
						const operation = this.getNodeParameter('operation', i, 'upload') as string;
						if (!FILE_OPERATIONS.has(operation)) {
							throw new NodeFailure('SSH-019', 'Invalid File operation.');
						}

						const operationTimeoutMs = parseOptionalTimeoutSeconds(
							this.getNodeParameter('options.operationTimeout', i, 60),
							'Operation Timeout (Seconds)',
						);

						const connectConfig = buildSshConnectConfig({
							authentication,
							credentials: sshCredentials,
							expectedHostDigest,
							readyTimeoutMs,
							onHostKeyMismatch: () => {
								hostKeyMismatch = true;
							},
						});

						const activeSsh = await ensureConnected(connKey, connectConfig, (code) => {
							failureCode = code;
						});

						const runSftp = async (): Promise<INodeExecutionData[]> => {
							checkCancellation();
							if (!sftp) {
								failureCode = 'SSH-038';
								const nextSftp = await activeSsh.requestSFTP();
								if (ssh !== activeSsh || signal?.aborted) {
									nextSftp.end();
									return [];
								}
								const forget = () => {
									if (sftp === nextSftp) sftp = undefined;
								};
								nextSftp.once('close', forget);
								nextSftp.once('end', forget);
								sftp = nextSftp;
							}
							failureCode = 'SSH-039';
							const activeSftp = sftp;
							if (operation === 'upload') {
								const useBinary = Boolean(this.getNodeParameter('binaryData', i, true));
								const remotePath = this.getNodeParameter('path', i, '') as string;
								const explicitFileName = this.getNodeParameter('options.fileName', i, '') as string;
								const overwrite = Boolean(this.getNodeParameter('options.overwrite', i, true));
								const createDirectories = Boolean(
									this.getNodeParameter('options.createDirectories', i, true),
								);
								const atomic = Boolean(this.getNodeParameter('options.atomic', i, true));
								const mode = parseOptionalOctalMode(this.getNodeParameter('options.mode', i, ''));

								let source: Buffer | Readable;
								let targetPath: string;

								if (useBinary) {
									const binaryPropertyName = this.getNodeParameter(
										'binaryPropertyName',
										i,
										'data',
									) as string;
									const binaryMetadata = this.helpers.assertBinaryData(i, binaryPropertyName);
									targetPath = resolveUploadTargetPath(remotePath, explicitFileName.trim() || binaryMetadata.fileName);
									source = binaryMetadata.id
										? await this.helpers.getBinaryStream(binaryMetadata.id)
										: await this.helpers.getBinaryDataBuffer(i, binaryPropertyName);
								} else {
									targetPath = resolveUploadTargetPath(remotePath, explicitFileName);
									const fileContent = this.getNodeParameter('fileContent', i, '') as string;
									source = Buffer.from(fileContent, 'utf8');
								}

								if (ssh !== activeSsh || signal?.aborted) {
									if (!Buffer.isBuffer(source)) source.destroy();
									return [];
								}
								const uploadResult = await sftpUploadContent(activeSftp, source, targetPath, {
									overwrite,
									createDirectories,
									atomic,
									mode,
								});
								return [
									{
										json: { ...uploadResult },
										pairedItem: { item: i },
									},
								];
							}

							if (operation === 'download') {
								const remotePath = normalizeRemotePath(
									this.getNodeParameter('path', i, ''),
									'Remote Path',
								);
								const binaryPropertyName = this.getNodeParameter(
									'binaryPropertyName',
									i,
									'data',
								) as string;
								if (!binaryPropertyName.trim()) {
									throw new NodeFailure('SSH-029', 'Put Output File in Field must not be empty.');
								}
								const explicitFileName = (
									this.getNodeParameter('options.fileName', i, '') as string
								).trim();

								const stats = await sftpStatOptional(activeSftp, remotePath, true);
								if (!stats) {
									throw new NodeFailure('SSH-026', `Remote file "${remotePath}" does not exist.`);
								}
								if (stats.isDirectory()) {
									throw new NodeFailure('SSH-030', `Remote path "${remotePath}" is a directory, not a file.`);
								}

								const outputFileName = explicitFileName || path.posix.basename(remotePath) || 'file';
								const readStream = activeSftp.createReadStream(remotePath);
								let prepared;
								try {
									prepared = await this.helpers.prepareBinaryData(readStream, outputFileName);
								} catch (error) {
									readStream.destroy();
									throw error;
								}
								return [
									{
										json: {
											downloaded: true,
											path: remotePath,
											fileName: outputFileName,
											size: stats.size ?? 0,
										},
										binary: {
											[binaryPropertyName]: prepared,
										},
										pairedItem: { item: i },
									},
								];
							}

							if (operation === 'list') {
								const remotePath = this.getNodeParameter('path', i, '/') as string;
								const recursive = Boolean(this.getNodeParameter('options.recursive', i, false));
								const followSymlinks = Boolean(
									this.getNodeParameter('options.followSymlinks', i, false),
								);
								const entries = await sftpListEntries(activeSftp, remotePath, {
									recursive,
									followSymlinks,
								});
								return entries.map((entry) => ({
									json: { ...entry },
									pairedItem: { item: i },
								}));
							}

							if (operation === 'delete') {
								const remotePath = this.getNodeParameter('path', i, '') as string;
								const recursive = Boolean(this.getNodeParameter('options.recursive', i, false));
								const deleted = await sftpDeletePath(activeSftp, remotePath, recursive);
								return [
									{
										json: { ...deleted },
										pairedItem: { item: i },
									},
								];
							}

							if (operation === 'rename') {
								const oldPath = this.getNodeParameter('oldPath', i, '') as string;
								const newPath = this.getNodeParameter('newPath', i, '') as string;
								const overwrite = Boolean(this.getNodeParameter('options.overwrite', i, true));
								const renamed = await sftpRenamePath(activeSftp, oldPath, newPath, overwrite);
								return [
									{
										json: { ...renamed },
										pairedItem: { item: i },
									},
								];
							}

							// createDirectory
							const remotePath = this.getNodeParameter('path', i, '') as string;
							const createDirectories = Boolean(
								this.getNodeParameter('options.createDirectories', i, true),
							);
							const mode = parseOptionalOctalMode(this.getNodeParameter('options.mode', i, ''));
							const created = await sftpCreateDirectory(
								activeSftp,
								remotePath,
								createDirectories,
								mode,
							);
							return [
								{
									json: { ...created },
									pairedItem: { item: i },
								},
							];
						};

						const sftpResults = await withOperationTimeout(
							runSftp(),
							operationTimeoutMs,
							closeConnections,
							'SFTP operation',
							signal,
						);
						checkCancellation();
						for (const result of sftpResults) returnItems.push(result);
					}
				} catch (error) {
					checkCancellation();
					if (
						hostKeyMismatch ||
						failureCode === 'SSH-036' ||
						failureCode === 'SSH-037' ||
						failureCode === 'SSH-038' ||
						!ssh?.isConnected()
					) {
						closeConnections();
					} else if (failureCode === 'SSH-039' && !(error instanceof NodeFailure)) {
						try {
							sftp?.end();
						} catch {
							// Ignore SFTP close errors
						}
						sftp = undefined;
					}

					const safeMessage = formatFailure(
						error,
						sanitizeErrorMessage(error, activeSecrets, hostKeyMismatch),
						hostKeyMismatch ? 'SSH-033' : failureCode,
					);
					if (this.continueOnFail()) {
						returnItems.push({
							json: {
								error: safeMessage,
							},
							pairedItem: {
								item: i,
							},
						});
						continue;
					}
					throw new NodeOperationError(this.getNode(), safeMessage, { itemIndex: i });
				}
			}
		} finally {
			signal?.removeEventListener('abort', cancel);
			closeConnections();
		}

		return [returnItems];
	}
}
