import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';

const repo = process.env.GITHUB_REPOSITORY;
const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const gh = (...args) => execFileSync('gh', args, { encoding: 'utf8' }).trim();
const api = (path, ...args) => gh('api', `repos/${repo}/${path}`, ...args);
const output = (values) => {
  for (const [key, value] of Object.entries(values)) {
    appendFileSync(process.env.GITHUB_OUTPUT, `${key}=${value}\n`);
  }
};
const isStable = (version) => /^\d+\.\d+\.\d+$/.test(version);
const changed = (base, head) => execFileSync('bash', [
  '.github/scripts/program-changes.sh', base, head,
], { encoding: 'utf8' }).trim() === 'program=true';

function latestRelease() {
  const versions = JSON.parse(api('releases?per_page=100', '--paginate', '--slurp'))
    .flat()
    .filter((release) => !release.draft && !release.prerelease && /^v\d+\.\d+\.\d+$/.test(release.tag_name));
  return versions.sort((left, right) => compare(right.tag_name.slice(1), left.tag_name.slice(1)))[0];
}

function compare(left, right) {
  const a = left.split('.').map(Number);
  const b = right.split('.').map(Number);
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

function weeklySelection() {
  const run = JSON.parse(api(`actions/runs/${process.env.GITHUB_RUN_ID}`));
  const created = new Date(run.created_at);
  const cutoff = new Date(created);
  cutoff.setUTCHours(17, 0, 0, 0);
  cutoff.setUTCDate(cutoff.getUTCDate() - ((cutoff.getUTCDay() + 2) % 7));
  if (cutoff > created) cutoff.setUTCDate(cutoff.getUTCDate() - 7);
  const week = cutoff.toISOString();
  const activity = JSON.parse(api('activity?ref=refs/heads/main&direction=desc&per_page=100', '--paginate', '--slurp')).flat();
  const entry = activity.find((item) => item.timestamp <= week && item.after !== '0'.repeat(40));
  if (!entry || !/^[a-f0-9]{40}$/.test(entry.after)) throw new Error(`Cannot establish main at ${week}`);
  return { key: `weekly:${week}`, source: entry.after };
}

function verifyDevScan(source) {
  const previous = git('rev-parse', `${source}^1`);
  const dev = git('rev-parse', `${source}^2`);
  if (previous !== event.before || changed(git('merge-base', previous, dev), previous)) {
    throw new Error('Merge first parent must be the previous main tip, with its program changes integrated into dev');
  }
  const pulls = JSON.parse(api('pulls?state=open&per_page=100', '--paginate', '--slurp')).flat();
  const blocked = pulls.filter((pull) => {
    if (/dependabot|automation\/trivy|security|dependenc|vulnerabilit|advisory/i.test(
      `${pull.user.login} ${pull.head.ref} ${pull.title}`)) return true;
    const files = JSON.parse(api(`pulls/${pull.number}/files?per_page=100`, '--paginate', '--slurp')).flat();
    return files.some((file) => file.filename === 'package-lock.json' || file.filename === '.trivyignore.yaml');
  });
  if (blocked.length) {
    throw new Error(`Open security or dependency PRs: ${blocked.map((pull) => `#${pull.number} ${pull.title}`).join(', ')}`);
  }
  const runs = JSON.parse(api(`actions/workflows/trivy.yml/runs?event=workflow_dispatch&branch=dev&head_sha=${dev}&status=success`));
  const mergeTime = Date.parse(event.head_commit.timestamp);
  const verified = runs.workflow_runs.some((run) =>
    run.display_title === `Trivy pre-merge ${dev}` &&
    Date.parse(run.updated_at) <= mergeTime &&
    mergeTime - Date.parse(run.run_started_at) < 60 * 60 * 1000);
  if (!verified) throw new Error(`Missing fresh pre-merge Trivy result for ${dev}`);
}

const ledger = JSON.parse(git('show', 'origin/main:.github/releases.json'));
const published = latestRelease();
const latest = published?.tag_name.slice(1);
const dryRun = process.env.GITHUB_EVENT_NAME === 'workflow_dispatch';
const weekly = process.env.GITHUB_EVENT_NAME === 'schedule';
let selection;

if (weekly) {
  selection = weeklySelection();
} else if (dryRun) {
  selection = { key: 'verification', source: process.env.GITHUB_SHA };
} else {
  const source = process.env.GITHUB_SHA;
  if (git('show', '-s', '--format=%B', source) !== "Merge branch 'dev'") {
    console.log('Skipped: main push is not a dev release merge');
    process.exit(0);
  }
  selection = { key: `feature:${source}`, source };
}

const existing = ledger[selection.key];
if (existing) {
  if (latest && compare(latest, existing.version) >= 0) {
    console.log(`Skipped: release v${existing.version} was already published`);
    process.exit(0);
  }
  selection = existing;
} else {
  const base = published ? git('rev-parse', `${published.tag_name}^{commit}`) : event.before ?? git('hash-object', '-t', 'tree', '/dev/null');
  if (!dryRun && !changed(base, selection.source)) {
    console.log('Skipped: no program changes since the latest stable release');
    process.exit(0);
  }
  const pending = Object.values(ledger).find((entry) => !latest || compare(entry.version, latest) > 0);
  if (!dryRun && pending) throw new Error(`Retry pending release v${pending.version} before allocating another version`);
  if (!weekly && !dryRun) verifyDevScan(selection.source);

  if (weekly && published && git('merge-base', 'origin/main', selection.source) !== selection.source) {
    throw new Error('Cutoff source is no longer in main history');
  }
  if (weekly && published && git('show', '-s', '--format=%ct', base) > git('show', '-s', '--format=%ct', selection.source)) {
    console.log('Skipped: current stable release is newer than the weekly cutoff');
    process.exit(0);
  }

  const manifest = JSON.parse(git('show', `${selection.source}:package.json`));
  const registry = await fetch(`https://registry.npmjs.org/${encodeURIComponent(manifest.name)}`);
  if (!registry.ok) throw new Error(`Cannot verify reserved npm versions: HTTP ${registry.status}`);
  const npm = await registry.json();
  const allocated = [
    ...Object.keys(npm.versions),
    ...git('tag', '--list', 'v*').split('\n').map((tag) => tag.slice(1)),
    ...Object.values(ledger).map((entry) => entry.version),
  ].filter(isStable);
  const [major, minor] = (latest ?? manifest.version).split('.').map(Number);
  if (weekly || dryRun) {
    const patches = allocated.filter((version) => version.startsWith(`${major}.${minor}.`));
    const patch = Math.max(0, ...patches.map((version) => Number(version.split('.')[2])));
    selection.version = `${major}.${minor}.${patch + 1}`;
  } else {
    const minors = allocated.filter((version) => version.startsWith(`${major}.`));
    const next = Math.max(minor, ...minors.map((version) => Number(version.split('.')[1]))) + 1;
    selection.version = `${major}.${next}.0`;
  }
}
output({ ...selection, publish: !dryRun, run: true });
