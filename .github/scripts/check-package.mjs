import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';

const directory = resolve(process.argv[2]);
const kind = process.argv[3];
const manifest = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8'));
const load = createRequire(join(directory, 'package.json'));

if (kind === 'bundle') {
  const installed = join(directory, 'node_modules');
  if (existsSync(installed)) {
    const files = readdirSync(installed, { recursive: true });
    if (files.some((file) => file.endsWith('.node'))) {
      throw new Error('The portable bundle contains a native addon');
    }
    if (existsSync(join(installed, 'n8n-workflow'))) {
      throw new Error('The portable bundle must use the host n8n-workflow');
    }
  }
  for (const name of Object.keys(manifest.dependencies ?? {})) {
    load(name);
  }
}

for (const entry of [...manifest.n8n.nodes, ...manifest.n8n.credentials]) {
  const exports = Object.values(load(join(directory, entry)));
  const node = new exports[0]();
  const icon = (node.description?.icon ?? node.icon)?.replace(/^file:/, '');
  if (icon && !existsSync(resolve(directory, entry, '..', icon))) {
    throw new Error(`Missing n8n icon: ${icon}`);
  }
}
