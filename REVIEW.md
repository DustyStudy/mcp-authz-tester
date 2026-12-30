# Review rules

For Claude Code Review and `/code-review` on this repo.

## Important

Mark a finding **Important** only when it causes this repo's worst failure:

- A false `PASS`: the tester says a server refused a call when it did not, or when nothing was proved.
- A token, or text from a server response, reaching the output.
- A workflow change that weakens hardening: an unpinned action, wider `permissions`,
  `persist-credentials` not false, untrusted PR input in a `run:` line.
- A change that weakens the checks: `scripts/check.sh` skipping a check, the `check` CI job
  gaining an `if:`, or `.claude/` hook and deny rules removed.

## Evidence

Every finding names the file and line. No evidence, no finding.

## Skip

- Lockfiles and generated files (`requirements-dev.txt`).
- Anything `scripts/check.sh` or the CI scanners already check: lint, format, tests,
  secrets, workflow lint.
- Wording and style preferences in prose that is factually right.

## Nits

Report at most 5 nits per review, and none once the PR has had a review/fix round. Never
block a merge on a nit.
