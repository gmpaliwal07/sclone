import { run } from "./proc";
import { UserError } from "./types";

/** The owner/name of a github.com address. */
export function githubRepo(url: string): string | undefined {
  const m = /(?:^https:\/\/(?:[^/@]*@)?|@|^ssh:\/\/(?:[^/@]*@)?)github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/.exec(url);
  return m ? `${m[1]}/${m[2]}` : undefined;
}

function age(date: string): string {
  const days = Math.floor((Date.now() - Date.parse(date)) / 86_400_000);
  return days < 60 ? `${days} days` : days < 730 ? `${Math.floor(days / 30)} months` : `${Math.floor(days / 365)} years`;
}

/** Background information only. It never affects the verdict, because trusted repos get compromised too. */
export async function describeGithub(url: string): Promise<string | undefined> {
  const name = githubRepo(url);
  if (!name || !Bun.which("gh")) return;
  try {
    const [repo, owner] = await Promise.all([run("gh", ["api", `repos/${name}`]), run("gh", ["api", `users/${name.split("/")[0]}`])]);
    if (repo.code !== 0 || owner.code !== 0) throw new Error();
    const r = JSON.parse(repo.stdout);
    const o = JSON.parse(owner.stdout);
    return `${Number(r.stargazers_count).toLocaleString("en")} stars · created ${age(r.created_at)} ago · owner joined ${age(o.created_at)} ago${r.archived ? " · archived" : ""}${r.fork ? " · fork" : ""}`;
  } catch {
    return "GitHub details unavailable";
  }
}

export interface PullRequest {
  number: number;
  title?: string;
  author?: string;
}

export async function openPullRequests(url: string): Promise<PullRequest[]> {
  const name = githubRepo(url);
  if (!name) throw new UserError("--prs only works with github.com addresses. Use --pr <number> instead");
  if (!Bun.which("gh")) throw new UserError('--prs needs the GitHub CLI ("gh"). Use --pr <number> instead');
  const result = await run("gh", ["api", "--paginate", `repos/${name}/pulls?state=open&per_page=100`, "--jq", ".[] | {number, title, author: .user.login} | tojson"]);
  if (result.code !== 0) throw new UserError("The list of pull requests could not be read from GitHub");
  return result.stdout.split("\n").filter(Boolean).map((line) => JSON.parse(line));
}
