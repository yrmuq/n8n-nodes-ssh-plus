import { credentialLabel, credentialName } from '../nodes/identity';
import type { ICredentialType, INodeProperties } from 'n8n-workflow';

/**
 * Credential holding a single masked secret string to be delivered to a remote
 * SSH command over stdin.
 */
export class SshStdinSecret implements ICredentialType {
	name = credentialName;

	displayName = credentialLabel;

	icon = 'file:sshStdinSecret.svg' as const;

	documentationUrl = 'https://github.com/yrmuq/n8n-nodes-ssh-plus#readme';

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
				'Single-line secret sent via stdin. Values under four characters are masked only as separate words. Use a longer value to protect embedded matches.',
		},
	];
}
