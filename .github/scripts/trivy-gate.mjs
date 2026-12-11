import { execFileSync } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';

const read = (file) => JSON.parse(readFileSync(file, 'utf8'));
const findings = (path) => read(path).Results?.flatMap((target) =>
  (target.Vulnerabilities ?? []).filter((entry) =>
    ['HIGH', 'CRITICAL'].includes(entry.Severity) && entry.FixedVersion)
    .map((entry) => ({ ...entry, target: target.Target, platform: target.Type }))) ?? [];
const full = findings('trivy.json');
const gated = findings('trivy-gate.json');
const key = (entry) => JSON.stringify([entry.VulnerabilityID, entry.PkgName, entry.InstalledVersion, entry.target]);
const included = new Set(gated.map(key));
const registries = new Map();

async function fixedInRegistry(entry) {
  if (entry.platform !== 'npm') throw new Error(`Unexpected vulnerability platform: ${entry.platform}`);
  const name = entry.PkgName;
  if (!registries.has(name)) {
    const response = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`);
    if (!response.ok) throw new Error(`Cannot verify published fixes for ${name}: HTTP ${response.status}`);
    registries.set(name, (await response.json()).versions);
  }
  const versions = registries.get(name);
  return entry.FixedVersion.split(',').map((version) => version.trim()).filter((version) => Object.hasOwn(versions, version));
}

const verified = [];
for (const entry of full) {
  const versions = await fixedInRegistry(entry);
  if (versions.length) verified.push({ ...entry, versions });
}
const waived = verified.filter((entry) => !included.has(key(entry)));
const blocking = verified.filter((entry) => included.has(key(entry)));
const summary = process.env.GITHUB_STEP_SUMMARY;
const print = (title, entries) => {
  appendFileSync(summary, `\n### ${title}\n`);
  for (const entry of entries) {
    appendFileSync(summary, `- ${entry.VulnerabilityID} · ${entry.PkgName} · ${entry.platform} · ${entry.InstalledVersion} → ${entry.versions.join(', ')}\n`);
  }
};
if (waived.length) {
  if (!existsSync('.trivyignore.yaml')) throw new Error('The gate omitted findings without a waiver file');
  print('Findings exempted by the native Trivy gate', waived);
  const waivers = JSON.parse(execFileSync('ruby', [
    '-rdate', '-ryaml', '-rjson', '-e',
    'puts JSON.generate(YAML.safe_load_file(".trivyignore.yaml", permitted_classes: [Date]).fetch("vulnerabilities", []))',
  ], { encoding: 'utf8' }));
  for (const waiver of waivers.filter((entry) => waived.some((item) => item.VulnerabilityID === entry.id))) {
    appendFileSync(summary, `- ${waiver.id} · expires ${waiver.expired_at} · ${waiver.statement}\n`);
  }
}
if (blocking.length) {
  print('Blocking findings with published fixes', blocking);
  throw new Error(`${blocking.length} Trivy findings block this release`);
}
