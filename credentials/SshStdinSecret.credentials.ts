import type { ICredentialType, INodeProperties } from 'n8n-workflow';

/**
 * Credential holding a single masked secret string to be delivered to a remote
 * SSH command over stdin.
 */
export class SshStdinSecret implements ICredentialType {
	name = 'sshPlusPassword';

	displayName = 'SSH+ Password';

	icon = 'file:sshStdinSecret.svg' as const;

	documentationUrl = 'ssh';

	properties: INodeProperties[] = [
		{
			displayName: 'Value',
			name: 'value',
			type: 'string',
			typeOptions: {
				password: true,
			},
			default: '',
			required: true,
			description:
				'Single-line secret passed via stdin (followed by a single newline). Empty values and embedded newlines are rejected.',
		},
	];
}
