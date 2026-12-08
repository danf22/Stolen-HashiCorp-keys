export interface GitHubSubjectProps {
  readonly githubOrg: string;
  readonly githubRepo: string;
  /** Numeric owner ID. Set it when GitHub issues ID-based subjects (repo:org@ID/repo@ID:...). */
  readonly githubOwnerId?: string;
  /** Numeric repository ID. Set together with githubOwnerId. */
  readonly githubRepoId?: string;
}

/** Prefix of the OIDC `sub` claim for this repo, up to and including `environment:`. */
export function subjectPrefix(p: GitHubSubjectProps): string {
  const owner = p.githubOwnerId ? `${p.githubOrg}@${p.githubOwnerId}` : p.githubOrg;
  const repo = p.githubRepoId ? `${p.githubRepo}@${p.githubRepoId}` : p.githubRepo;
  return `repo:${owner}/${repo}:environment:`;
}
