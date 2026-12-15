import { NodeFailure } from './errors';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { FileEntryWithStats, SFTPWrapper, Stats } from 'ssh2';

const S_IFMT = 0o170000;
const S_IFDIR = 0o040000;
const S_IFLNK = 0o120000;

export type SftpEntryType = 'd' | '-' | 'l';

export interface SftpListEntry {
	name: string;
	path: string;
	type: SftpEntryType;
	size: number;
	modifyTime: string;
	accessTime: string;
	mode: string;
	rights: string;
	owner: number;
	group: number;
}

export interface SftpUploadOptions {
	overwrite: boolean;
	createDirectories: boolean;
	atomic: boolean;
	mode?: number;
}

export interface SftpUploadResult {
	uploaded: true;
	path: string;
	size: number;
}

export interface SftpListOptions {
	recursive: boolean;
	followSymlinks: boolean;
}

export interface SftpDeleteResult {
	deleted: true;
	path: string;
	type: 'file' | 'directory';
}

export interface SftpRenameResult {
	renamed: true;
	oldPath: string;
	newPath: string;
}

export interface SftpCreateDirectoryResult {
	created: true;
	path: string;
}

/**
 * Wraps a Node-style callback invocation on `SFTPWrapper` into a Promise.
 */
function sftpCall<T>(invoke: (cb: (err: Error | null | undefined, res: T) => void) => void): Promise<T> {
	return new Promise<T>((resolve, reject) => {
		invoke((err, res) => {
			if (err) {
				reject(err);
			} else {
				resolve(res);
			}
		});
	});
}

function sftpVoidCall(invoke: (cb: (err?: Error | null) => void) => void): Promise<void> {
	return new Promise<void>((resolve, reject) => {
		invoke((err) => {
			if (err) {
				reject(err);
			} else {
				resolve();
			}
		});
	});
}

function isNotFoundError(error: unknown): boolean {
	if (!error || typeof error !== 'object') {
		return false;
	}
	const err = error as { code?: unknown; message?: unknown };
	return err.code === 2 || err.code === 'ENOENT' || err.message === 'No such file';
}

function isDirectoryFromStats(stats: Stats): boolean {
	if (typeof stats.isDirectory === 'function') {
		return stats.isDirectory();
	}
	return (stats.mode & S_IFMT) === S_IFDIR;
}

function isSymlinkFromStats(stats: Stats): boolean {
	if (typeof stats.isSymbolicLink === 'function') {
		return stats.isSymbolicLink();
	}
	return (stats.mode & S_IFMT) === S_IFLNK;
}

function entryTypeFromStats(stats: Stats, longname?: string): SftpEntryType {
	if (isSymlinkFromStats(stats)) {
		return 'l';
	}
	if (isDirectoryFromStats(stats)) {
		return 'd';
	}
	if (longname && (longname[0] === 'd' || longname[0] === 'l' || longname[0] === '-')) {
		return longname[0];
	}
	return '-';
}

function formatModeOctal(mode: number): string {
	return `0${(mode & 0o7777).toString(8).padStart(3, '0')}`;
}

function extractRights(mode: number, longname?: string): string {
	if (longname && longname.length >= 10 && /^[dlcbps-][rwxstST-]{9}/.test(longname)) {
		return longname.slice(1, 10);
	}
	const bits = mode & 0o777;
	const chars = ['r', 'w', 'x'];
	let out = '';
	for (let shift = 6; shift >= 0; shift -= 3) {
		const triad = (bits >> shift) & 0o7;
		out += triad & 4 ? chars[0] : '-';
		out += triad & 2 ? chars[1] : '-';
		out += triad & 1 ? chars[2] : '-';
	}
	return out;
}

function getTemporarySftpPath(remoteFile: string): string {
	const dir = path.posix.dirname(remoteFile);
	const base = path.posix.basename(remoteFile);
	const tempName = `.${base}.${randomBytes(6).toString('hex')}.tmp`;
	return path.posix.join(dir, tempName);
}

/**
 * Normalizes a remote POSIX path and rejects empty strings.
 */
export function normalizeRemotePath(rawPath: unknown, fieldLabel = 'Remote Path'): string {
	if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
		throw new NodeFailure('SSH-020', `${fieldLabel} must not be empty.`);
	}
	const unixified = rawPath.trim().replace(/\\/g, '/');
	const hadTrailingSlash = unixified.length > 1 && unixified.endsWith('/');
	const normalized = path.posix.normalize(unixified);
	if (hadTrailingSlash && !normalized.endsWith('/')) {
		return `${normalized}/`;
	}
	return normalized;
}

/**
 * Parses an optional octal POSIX permissions string such as `0644` or `755`.
 */
export function parseOptionalOctalMode(rawMode: unknown): number | undefined {
	if (rawMode === undefined || rawMode === null) {
		return undefined;
	}
	if (typeof rawMode === 'number') {
		if (!Number.isInteger(rawMode) || rawMode < 0 || rawMode > 0o7777) {
			throw new NodeFailure('SSH-021', 'File Mode must be a valid octal permission such as 0644 or 0755.');
		}
		return rawMode;
	}
	if (typeof rawMode !== 'string') {
		throw new NodeFailure('SSH-021', 'File Mode must be a valid octal permission such as 0644 or 0755.');
	}
	const trimmed = rawMode.trim();
	if (trimmed.length === 0) {
		return undefined;
	}
	if (!/^[0-7]{3,4}$/.test(trimmed)) {
		throw new NodeFailure('SSH-021', 'File Mode must be a 3- or 4-digit octal permission (e.g. 0644 or 0755).');
	}
	return Number.parseInt(trimmed, 8);
}

/**
 * Resolves the target file path for SFTP upload, appending `fallbackFileName`
 * if `remotePath` points to a directory (trailing slash).
 */
export function resolveUploadTargetPath(remotePath: string, fileName?: string): string {
	const normalized = normalizeRemotePath(remotePath, 'Remote Path');
	if (!normalized.endsWith('/')) {
		return normalized;
	}
	const cleanName = typeof fileName === 'string' ? path.posix.basename(fileName.trim()) : '';
	if (!cleanName || cleanName === '.' || cleanName === '..') {
		throw new NodeFailure(
			'SSH-022',
			'Remote Path ends with "/" but no file name is available. Specify the full Remote Path or set File Name in Options.',
		);
	}
	return path.posix.join(normalized, cleanName);
}

/**
 * Stats a remote path via SFTP, returning `null` if it does not exist.
 */
export async function sftpStatOptional(
	sftp: SFTPWrapper,
	remotePath: string,
	followSymlinks = true,
): Promise<Stats | null> {
	try {
		return await sftpCall<Stats>((cb) =>
			followSymlinks ? sftp.stat(remotePath, cb) : sftp.lstat(remotePath, cb),
		);
	} catch (error) {
		if (isNotFoundError(error)) {
			return null;
		}
		throw error;
	}
}

/**
 * Creates a directory via SFTP, optionally creating missing parents (`mkdir -p`)
 * and applying POSIX permissions.
 */
export async function sftpCreateDirectory(
	sftp: SFTPWrapper,
	dirPath: string,
	createDirectories: boolean,
	mode?: number,
): Promise<SftpCreateDirectoryResult> {
	const cleanPath = normalizeRemotePath(dirPath, 'Remote Path').replace(/\/+$/, '') || '/';
	const attrs = mode !== undefined ? { mode } : undefined;

	if (!createDirectories) {
		await sftpVoidCall((cb) => (attrs ? sftp.mkdir(cleanPath, attrs, cb) : sftp.mkdir(cleanPath, cb)));
		if (mode !== undefined) {
			await sftpVoidCall((cb) => sftp.chmod(cleanPath, mode, cb));
		}
		return { created: true, path: cleanPath };
	}

	const existing = await sftpStatOptional(sftp, cleanPath, true);
	if (existing) {
		if (!isDirectoryFromStats(existing)) {
			throw new NodeFailure('SSH-023', `Remote path "${cleanPath}" already exists and is not a directory.`);
		}
		if (mode !== undefined) {
			await sftpVoidCall((cb) => sftp.chmod(cleanPath, mode, cb));
		}
		return { created: true, path: cleanPath };
	}

	const isAbsolute = cleanPath.startsWith('/');
	const segments = cleanPath.split('/').filter((segment) => segment.length > 0);
	let current = isAbsolute ? '' : '.';

	for (const segment of segments) {
		current = current === '' ? `/${segment}` : current === '.' ? segment : `${current}/${segment}`;
		const stat = await sftpStatOptional(sftp, current, true);
		if (stat) {
			if (!isDirectoryFromStats(stat)) {
				throw new NodeFailure('SSH-023', `Remote path "${current}" already exists and is not a directory.`);
			}
			continue;
		}
		const targetAttrs = current === cleanPath ? attrs : undefined;
		try {
			await sftpVoidCall((cb) => (targetAttrs ? sftp.mkdir(current, targetAttrs, cb) : sftp.mkdir(current, cb)));
		} catch (error) {
			// Handle concurrent mkdir creation by re-checking whether it became a directory
			const raced = await sftpStatOptional(sftp, current, true);
			if (!raced || !isDirectoryFromStats(raced)) {
				throw error;
			}
		}
	}

	if (mode !== undefined) {
		await sftpVoidCall((cb) => sftp.chmod(cleanPath, mode, cb));
	}

	return { created: true, path: cleanPath };
}

async function sftpReplacePath(
	sftp: SFTPWrapper,
	srcPath: string,
	destPath: string,
): Promise<void> {
	try {
		await sftpVoidCall((cb) => sftp.ext_openssh_rename(srcPath, destPath, cb));
		return;
	} catch {
		// Fall back to standard SFTP rename if server does not advertise posix-rename@openssh.com
	}

	try {
		await sftpVoidCall((cb) => sftp.rename(srcPath, destPath, cb));
	} catch (renameErr) {
		const destStat = await sftpStatOptional(sftp, destPath, false);
		if (destStat && !isDirectoryFromStats(destStat)) {
			await sftpVoidCall((cb) => sftp.unlink(destPath, cb));
			await sftpVoidCall((cb) => sftp.rename(srcPath, destPath, cb));
			return;
		}
		throw renameErr;
	}
}

/**
 * Uploads a Buffer or Readable stream to a remote SFTP path with support for
 * overwrite checks, recursive parent creation, atomic temp-file swaps, and `chmod`.
 */
export async function sftpUploadContent(
	sftp: SFTPWrapper,
	source: Buffer | Readable,
	targetPath: string,
	options: SftpUploadOptions,
): Promise<SftpUploadResult> {
	const cleanPath = normalizeRemotePath(targetPath, 'Remote Path');
	const existing = await sftpStatOptional(sftp, cleanPath, false);

	if (existing) {
		if (isDirectoryFromStats(existing)) {
			throw new NodeFailure(
				'SSH-024',
				`Remote path "${cleanPath}" is a directory; provide a full file path or File Name.`,
			);
		}
		if (!options.overwrite) {
			throw new NodeFailure('SSH-025', `Remote file "${cleanPath}" already exists and Overwrite is disabled.`);
		}
	}

	const parentDir = path.posix.dirname(cleanPath);
	if (options.createDirectories && parentDir && parentDir !== '.' && parentDir !== '/') {
		await sftpCreateDirectory(sftp, parentDir, true);
	}

	const writeTarget = options.atomic ? getTemporarySftpPath(cleanPath) : cleanPath;
	const readable = Buffer.isBuffer(source) ? Readable.from(source) : source;
	let bytesWritten = Buffer.isBuffer(source) ? source.length : 0;

	if (!Buffer.isBuffer(source)) {
		readable.on('data', (chunk: Buffer | string) => {
			bytesWritten += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(chunk);
		});
	}

	const writeStream = sftp.createWriteStream(
		writeTarget,
		options.mode !== undefined ? { mode: options.mode } : undefined,
	);
	const closePromise = once(writeStream, 'close');
	// Prevent unhandled rejection if pipeline fails before awaiting closePromise
	closePromise.catch(() => {});

	try {
		await pipeline(readable, writeStream);
		await closePromise;

		if (options.mode !== undefined) {
			await sftpVoidCall((cb) => sftp.chmod(writeTarget, options.mode!, cb));
		}

		if (options.atomic) {
			if (options.overwrite) {
				await sftpReplacePath(sftp, writeTarget, cleanPath);
			} else {
				await sftpVoidCall((cb) => sftp.rename(writeTarget, cleanPath, cb));
			}
		}
	} catch (error) {
		if (options.atomic) {
			await sftpVoidCall((cb) => sftp.unlink(writeTarget, cb)).catch(() => {});
		}
		throw error;
	}

	return {
		uploaded: true,
		path: cleanPath,
		size: bytesWritten,
	};
}

/**
 * Lists files and directories in a remote SFTP directory, optionally recursing.
 */
export async function sftpListEntries(
	sftp: SFTPWrapper,
	remotePath: string,
	options: SftpListOptions,
): Promise<SftpListEntry[]> {
	const rootDir = normalizeRemotePath(remotePath, 'Remote Path').replace(/\/+$/, '') || '/';
	const results: SftpListEntry[] = [];
	const visitedDirs = new Set<string>();

	const resolveCanonicalDir = async (dirPath: string): Promise<string> => {
		try {
			return await sftpCall<string>((cb) => sftp.realpath(dirPath, cb));
		} catch {
			return dirPath;
		}
	};

	const walk = async (dirPath: string): Promise<void> => {
		if (options.recursive && options.followSymlinks) {
			const canonical = await resolveCanonicalDir(dirPath);
			if (visitedDirs.has(canonical)) {
				return;
			}
			visitedDirs.add(canonical);
		}
		const rawEntries = await sftpCall<FileEntryWithStats[]>((cb) => sftp.readdir(dirPath, cb));
		const sorted = [...rawEntries].sort((a, b) => a.filename.localeCompare(b.filename));

		for (const entry of sorted) {
			if (entry.filename === '.' || entry.filename === '..') {
				continue;
			}
			const fullPath = dirPath === '/' ? `/${entry.filename}` : `${dirPath}/${entry.filename}`;
			let stats = entry.attrs;
			if (options.followSymlinks && isSymlinkFromStats(stats)) {
				const resolved = await sftpStatOptional(sftp, fullPath, true);
				if (resolved) {
					stats = resolved;
				}
			}

			const type = entryTypeFromStats(stats, entry.longname);
			results.push({
				name: entry.filename,
				path: fullPath,
				type,
				size: stats.size ?? 0,
				modifyTime: new Date((stats.mtime ?? 0) * 1000).toISOString(),
				accessTime: new Date((stats.atime ?? 0) * 1000).toISOString(),
				mode: formatModeOctal(stats.mode ?? 0),
				rights: extractRights(stats.mode ?? 0, entry.longname),
				owner: stats.uid ?? 0,
				group: stats.gid ?? 0,
			});

			if (options.recursive && type === 'd') {
				await walk(fullPath);
			}
		}
	};

	await walk(rootDir);
	return results;
}

/**
 * Deletes a file, symlink, or directory over SFTP (recursively when enabled).
 */
export async function sftpDeletePath(
	sftp: SFTPWrapper,
	remotePath: string,
	recursive: boolean,
): Promise<SftpDeleteResult> {
	const cleanPath = normalizeRemotePath(remotePath, 'Remote Path');
	const targetStat = await sftpStatOptional(sftp, cleanPath, false);
	if (!targetStat) {
		throw new NodeFailure('SSH-026', `Remote path "${cleanPath}" does not exist.`);
	}

	if (!isDirectoryFromStats(targetStat)) {
		await sftpVoidCall((cb) => sftp.unlink(cleanPath, cb));
		return { deleted: true, path: cleanPath, type: 'file' };
	}

	const normalizedDir = cleanPath.replace(/\/+$/, '') || '/';
	if (normalizedDir === '/') {
		throw new NodeFailure('SSH-027', 'Refusing to delete remote root directory "/".');
	}

	if (!recursive) {
		await sftpVoidCall((cb) => sftp.rmdir(normalizedDir, cb));
		return { deleted: true, path: normalizedDir, type: 'directory' };
	}

	const removeDirRecursive = async (dir: string): Promise<void> => {
		const entries = await sftpCall<FileEntryWithStats[]>((cb) => sftp.readdir(dir, cb));
		for (const entry of entries) {
			if (entry.filename === '.' || entry.filename === '..') {
				continue;
			}
			const childPath = `${dir}/${entry.filename}`;
			if (isDirectoryFromStats(entry.attrs) && !isSymlinkFromStats(entry.attrs)) {
				await removeDirRecursive(childPath);
			} else {
				await sftpVoidCall((cb) => sftp.unlink(childPath, cb));
			}
		}
		await sftpVoidCall((cb) => sftp.rmdir(dir, cb));
	};

	await removeDirRecursive(normalizedDir);
	return { deleted: true, path: normalizedDir, type: 'directory' };
}

/**
 * Renames or moves a remote file or directory over SFTP.
 */
export async function sftpRenamePath(
	sftp: SFTPWrapper,
	oldPath: string,
	newPath: string,
	overwrite: boolean,
): Promise<SftpRenameResult> {
	const cleanOld = normalizeRemotePath(oldPath, 'Old Path');
	const cleanNew = normalizeRemotePath(newPath, 'New Path');

	if (!overwrite) {
		const existingDest = await sftpStatOptional(sftp, cleanNew, false);
		if (existingDest) {
			throw new NodeFailure('SSH-028', `Destination path "${cleanNew}" already exists and Overwrite is disabled.`);
		}
		await sftpVoidCall((cb) => sftp.rename(cleanOld, cleanNew, cb));
	} else {
		await sftpReplacePath(sftp, cleanOld, cleanNew);
	}

	return {
		renamed: true,
		oldPath: cleanOld,
		newPath: cleanNew,
	};
}
