// Both the node and its credential load the identity of the installed package.
const dev = require('../../package.json').name === '@yrmuq/n8n-nodes-ssh-plus-dev';

export const nodeName = dev ? 'sshPlusDev' : 'sshPlus';
export const displayName = dev ? 'SSH+ dev' : 'SSH+';
export const credentialName = dev ? 'sshPlusPasswordDev' : 'sshPlusPassword';
export const credentialLabel = dev ? 'SSH+ Password dev' : 'SSH+ Password';
