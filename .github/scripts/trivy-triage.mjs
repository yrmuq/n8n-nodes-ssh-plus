import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { api, git, openPulls, openUpdate } from './github-pr.mjs';

const npm = (...args) => execFileSync('npm', args, { encoding: 'utf8' }).trim();
const { valid, gt, major, satisfies, sort } = createRequire(join(npm('root', '-g'), 'npm/package.json'))('semver');
const directory = process.argv[2];
const read = (file) => JSON.parse(readFileSync(file, 'utf8'));
const findings = (file) => read(join(directory, file)).Results
  .filter((result) => result.Type === 'npm')
  .flatMap((result) => result.Vulnerabilities ?? []);
const sha = readFileSync(join(directory, 'scan-sha'), 'utf8').trim();
if (sha !== process.env.GITHUB_SHA || sha !== git('rev-parse', 'HEAD') || sha !== api('git/ref/heads/main').object.sha) {
  throw new Error('The scan does not describe the current main SHA');
}

const full = findings('trivy.json');
const filtered = existsSync(join(directory, 'triage.json')) ? findings('triage.json') : full;
const pulls = openPulls();
const manifest = read('package.json');
const packages = read('package-lock.json').packages;

for (const name of new Set(filtered.map((finding) => finding.PkgName))) {
  if (!/^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i.test(name)) continue;
  const affected = filtered.filter((finding) => finding.PkgName === name &&
    valid(finding.InstalledVersion) && finding.FixedVersion &&
    Object.entries(packages).some(([path, value]) =>
      path.endsWith(`node_modules/${name}`) && value.version === finding.InstalledVersion));
  if (!affected.length) continue;
  const advisories = [...new Set(affected.map((finding) => finding.VulnerabilityID))];
  if (pulls.some((pull) => pull.title.includes(name) || advisories.some((id) => pull.body?.includes(id)))) continue;
  const response = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`);
  if (!response.ok) throw new Error(`Could not verify npm fixes for ${name}: HTTP ${response.status}`);
  const registry = await response.json();
  const candidates = sort([...new Set(affected.flatMap((finding) =>
    finding.FixedVersion.split(',').map((version) => version.trim())))]
    .filter((version) => valid(version) && registry.versions[version]));
  const version = candidates.find((candidate) => affected.every((finding) =>
    finding.FixedVersion.split(',').map((entry) => entry.trim()).some((fixed) =>
      valid(fixed) && !gt(fixed, candidate) && gt(candidate, finding.InstalledVersion))));
  if (!version) continue;
  const majorUpdate = affected.some((finding) => major(finding.InstalledVersion) !== major(version));
  const next = structuredClone(manifest);
  const dependency = ['dependencies', 'devDependencies', 'optionalDependencies'].find((type) => next[type]?.[name]);
  if (dependency) {
    if (!satisfies(version, next[dependency][name])) next[dependency][name] = `^${version}`;
    else next[dependency][name] = version;
  } else {
    next.overrides = { ...next.overrides, [name]: version };
  }
  writeFileSync('package.json', JSON.stringify(next, null, 2) + '\n');
  try {
    npm('install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund');
    const changed = Object.entries(read('package-lock.json').packages).some(([path, value]) =>
      path.endsWith(`node_modules/${name}`) && value.version === version);
    if (!changed) throw new Error(`npm did not lock ${name} to the verified fix`);
    const identity = createHash('sha256').update(name).digest('hex').slice(0, 12);
    openUpdate({
      branch: `automation/trivy-${identity}`,
      title: `Fix ${name} vulnerabilities with npm ${version}`,
      body: [
        `Scan: \`${sha}\``,
        `npm update: ${majorUpdate ? 'major' : 'non-major'}`,
        `Package: ${name}`,
        `Advisories: ${advisories.join(', ')}`,
        ...affected.map((finding) => `- ${finding.VulnerabilityID}: ${finding.InstalledVersion} to ${version} (${finding.Severity})`),
      ].join('\n'),
      paths: ['package.json', 'package-lock.json'],
      scan: true,
    });
  } finally {
    git('restore', '--staged', '--worktree', 'package.json', 'package-lock.json');
  }
}

if (existsSync('.trivyignore.yaml') && !pulls.some((pull) => pull.head.ref === 'automation/trivy-waivers')) {
  const results = read(join(directory, 'trivy.json')).Results;
  const active = results.flatMap((result) =>
    [...(result.Vulnerabilities ?? []), ...(result.Misconfigurations ?? []), ...(result.Secrets ?? [])]
      .map((finding) => finding.VulnerabilityID ?? finding.ID ?? finding.RuleID));
  const updated = execFileSync('ruby', [
    '-rdate', '-ryaml', '-rjson', '-e',
    'data=YAML.safe_load_file(".trivyignore.yaml", permitted_classes: [Date]); ids=JSON.parse(STDIN.read); ' +
    'data.each_value { |entries| entries.reject! { |e| !ids.include?(e.fetch("id")) || (e["expired_at"] && Date.iso8601(e["expired_at"].to_s) < Date.today) } }; ' +
    'puts YAML.dump(data)',
  ], { input: JSON.stringify(active), encoding: 'utf8' });
  const originalCount = (readFileSync('.trivyignore.yaml', 'utf8').match(/^\s*-\s+id:/gm) ?? []).length;
  const nextCount = (updated.match(/^\s*-\s+id:/gm) ?? []).length;
  if (nextCount < originalCount) {
    writeFileSync('.trivyignore.yaml', updated);
    openUpdate({
      branch: 'automation/trivy-waivers',
      title: 'Remove expired or resolved Trivy waivers',
      body: `Scan: \`${sha}\``,
      paths: ['.trivyignore.yaml'],
    });
  }
}
