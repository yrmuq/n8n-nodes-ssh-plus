export class NodeFailure extends Error {
	constructor(readonly code: string, message: string) {
		super(message);
	}
}

export function formatFailure(error: unknown, safeMessage: string, fallbackCode: string): string {
	const code = error instanceof NodeFailure ? error.code : fallbackCode;
	return `[${code}] ${safeMessage}`;
}
