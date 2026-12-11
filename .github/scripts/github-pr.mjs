import { execFileSync } from 'node:child_process';

export const repo = process.env.GITHUB_REPOSITORY;
export const gh = (...args) => execFileSync('gh', args, { encoding: 'utf8' }).trim();
export const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
export const api = (path, ...args) => JSON.parse(gh('api', `repos/${repo}/${path}`, ...args));
export function apiList(path) {
  const entries = gh('api', `repos/${repo}/${path}`, '--paginate', '--jq', '.[]');
  return entries ? entries.split('\n').map((entry) => JSON.parse(entry)) : [];
}
export const openPulls = () => apiList('pulls?state=open&base=main&per_page=100');

export function openUpdate({ branch, title, body, paths, scan = false }) {
  const sha = git('rev-parse', 'HEAD');
  const current = api('git/ref/heads/main').object.sha;
  if (sha !== current) throw new Error('main advanced while preparing an update');
  git('config', 'user.name', 'github-actions[bot]');
  git('config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com');
  git('add', '--', ...paths);
  if (!git('diff', '--cached', '--name-only')) return;
  git('commit', '-m', title);
  git('push', 'origin', `HEAD:refs/heads/${branch}`);
  const pull = api('pulls', '-X', 'POST', '-f', `title=${title}`, '-f', `head=${branch}`,
    '-f', 'base=main', '-f', `body=${body}`);
  console.log(pull.html_url);
  gh('workflow', 'run', 'ci.yml', '--ref', branch);
  if (scan) gh('workflow', 'run', 'trivy.yml', '--ref', branch);
  git('switch', '--detach', sha);
}
