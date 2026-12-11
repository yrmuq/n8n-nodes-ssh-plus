import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { openPulls, openUpdate } from './github-pr.mjs';

const branch = 'automation/ubuntu-runner';
if (openPulls().some((pull) => pull.head.ref === branch)) process.exit(0);

const upstream = await fetch('https://raw.githubusercontent.com/actions/runner-images/main/README.md');
if (!upstream.ok) throw new Error(`Cannot fetch runner image list: HTTP ${upstream.status}`);
const readme = await upstream.text();
const lts = [...readme.matchAll(/^\| Ubuntu (\d+\.04)(?:<br>|\s*\|)/gm)]
  .map((match) => match[1]).sort((a, b) => Number(b) - Number(a))[0];
if (!lts || !readme.includes(`[ubuntu-${lts}]:`)) throw new Error('No supported Ubuntu LTS runner found');

const directory = '.github/workflows';
const paths = [];
for (const file of readdirSync(directory).filter((file) => file.endsWith('.yml'))) {
  const path = `${directory}/${file}`;
  const source = readFileSync(path, 'utf8');
  const updated = source.replace(/(runs-on:\s*)ubuntu-\d+\.04(-arm)?(?=\s*$)/gm, (line, prefix, arch = '') =>
    !arch || readme.includes(`[ubuntu-${lts}-arm64]:`) ? `${prefix}ubuntu-${lts}${arch}` : line);
  if (updated === source) continue;
  writeFileSync(path, updated);
  paths.push(path);
}
if (paths.length) openUpdate({
  branch,
  title: `Update CI runners to Ubuntu ${lts} LTS`,
  body: 'Source: https://github.com/actions/runner-images#available-images',
  paths,
});
