# Review rules

For Claude Code Review and `/code-review` on this repo.

> TODO after generating a repo: replace every `TODO` line below, then delete this note.

## Important

Mark a finding **Important** only when it causes this repo's worst failure:

- TODO: name the worst failure, e.g. an ARN without `${data.aws_partition.current.partition}`,
  a security group open to `0.0.0.0/0` on 22 or 3389, a KMS key without rotation, or a CLI
  that passes when it should fail.
- A workflow change that weakens hardening: an unpinned action, wider `permissions`,
  `persist-credentials` not false, untrusted PR input in a `run:` line.
- A change that weakens the checks: `scripts/check.sh` skipping a check, the `check` CI job
  gaining an `if:`, or `.claude/` hook and deny rules removed.

What broke before: TODO (link the PRs; add a line each time a bug gets through).

## Evidence

Every finding names the file and line. No evidence, no finding.

## Skip

- Lockfiles and generated files (TODO: list this repo's).
- Anything `scripts/check.sh` or the CI scanners already check: lint, format, tests,
  secrets, workflow lint.
- Wording and style preferences in prose that is factually right.

## Nits

Report at most 5 nits per review, and none once the PR has had a review/fix round. Never
block a merge on a nit.
