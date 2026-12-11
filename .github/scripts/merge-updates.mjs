import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { api, gh, openPulls, repo } from './github-pr.mjs';

const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
const trigger = event.workflow_run;
const sha = trigger.head_sha;
const branch = trigger.head_branch;
const semverMajor = (value) => /^(?:v|[~^])?(\d+)(?:\.|$)/.exec(value)?.[1];
const jobs = (run) => api(`actions/runs/${run}/jobs?filter=latest`).jobs;
const runs = (workflow) => api(`actions/workflows/${workflow}/runs?head_sha=${sha}&status=success`).workflow_runs;

function approvedDependabotDiff(pull, files) {
  const isNpm = files.some((file) => file.filename === 'package-lock.json');
  if (isNpm) {
    if (files.some((file) => !['package.json', 'package-lock.json'].includes(file.filename))) return false;
    const lock = (ref) => {
      const file = api(`contents/package-lock.json?ref=${encodeURIComponent(ref)}`);
      return JSON.parse(Buffer.from(file.content, 'base64')).packages;
    };
    const before = lock(pull.base.sha);
    const after = lock(pull.head.sha);
    return Object.entries(after).every(([name, value]) =>
      !name || !before[name] || before[name].version === value.version ||
      (semverMajor(before[name].version) !== undefined && semverMajor(before[name].version) === semverMajor(value.version)));
  }
  return files.every((file) => {
    if (!/^\.github\/workflows\/[^/]+\.ya?ml$/.test(file.filename) || !file.patch) return false;
    const changes = file.patch.split('\n').filter((line) => /^[+-][^+-]/.test(line));
    const parse = (line) => /uses:\s*(\S+)@[a-f0-9]{40}\s+#\s+v(\d+)\./.exec(line);
    const removed = changes.filter((line) => line.startsWith('-')).map(parse);
    const added = changes.filter((line) => line.startsWith('+')).map(parse);
    return removed.length === added.length && removed.length > 0 &&
      removed.every((old, index) => old && added[index] &&
        old[1] === added[index][1] && old[2] === added[index][2]);
  });
}

function verifiedTrivy(pull) {
  const name = /^Package: (\S+)$/m.exec(pull.body)?.[1];
  const advisories = /^Advisories: (.+)$/m.exec(pull.body)?.[1].split(', ');
  if (!name || !advisories?.length) return false;
  const run = runs('trivy.yml').find((entry) =>
    entry.head_repository.full_name === repo && entry.head_branch === branch && entry.event === 'workflow_dispatch');
  if (!run) return false;
  const directory = mkdtempSync(join(tmpdir(), 'trivy-fix-'));
  try {
    gh('run', 'download', String(run.id), '-n', 'trivy', '-D', directory);
    if (readFileSync(join(directory, 'scan-sha'), 'utf8').trim() !== sha) return false;
    const vulnerabilities = JSON.parse(readFileSync(join(directory, 'trivy.json'), 'utf8')).Results
      .flatMap((entry) => entry.Vulnerabilities ?? []);
    return !vulnerabilities.some((entry) => entry.PkgName === name && advisories.includes(entry.VulnerabilityID));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

for (const pull of openPulls().filter((entry) => entry.head.sha === sha && !entry.draft)) {
  const dependabot = pull.user.login === 'dependabot[bot]';
  const ours = pull.user.login === 'github-actions[bot]' && pull.head.repo.full_name === repo;
  if (!dependabot && !ours) continue;
  const files = api(`pulls/${pull.number}/files?per_page=100`, '--paginate', '--slurp').flat();
  if (!files.length) continue;
  if (dependabot && !approvedDependabotDiff(pull, files)) continue;
  if (dependabot && !runs("trivy.yml").some((run) => run.event === "pull_request")) continue;
  const trivyFix = ours && /^automation\/trivy-[a-f0-9]{12}$/.test(branch);
  if (trivyFix && (!pull.body?.includes('npm update: non-major') ||
      !approvedDependabotDiff(pull, files) || !verifiedTrivy(pull))) continue;
  if (ours && !trivyFix && !['automation/ubuntu-runner', 'automation/trivy-waivers'].includes(branch)) continue;
  const tested = runs('ci.yml').some((run) =>
    (dependabot ? run.event === 'pull_request' : run.event === 'workflow_dispatch' && run.head_branch === branch) &&
    jobs(run.id).some((job) => job.name === 'Typecheck and package smoke tests' && job.conclusion === 'success'));
  if (!tested) continue;

  const response = api(`pulls/${pull.number}`);
  if (response.mergeable !== true || response.head.sha !== sha || response.base.ref !== 'main') continue;
  const result = api(`pulls/${pull.number}/merge`, '-X', 'PUT', '-f', `sha=${sha}`, '-f', 'merge_method=merge');
  if (!result.merged) throw new Error(`PR #${pull.number} failed to merge`);
  gh('workflow', 'run', 'sync.yml', '--ref', 'main');
}
