# Repository CI template

Use this starter for DustyStudy repositories that use the shared security workflows. The [CI workflow](.github/workflows/ci.yml) runs the shared scan and static analysis jobs, and [Dependabot](.github/dependabot.yml) maintains GitHub Actions dependencies.

After copying the template, replace this README with the project’s purpose and setup instructions. Review the workflow triggers and add the project’s own tests. Open a pull request against `main` and check that the `scan` and `sast` jobs complete in GitHub Actions.

## After generating a repo

The template also ships a Claude agent baseline. Fill it in before starting Claude cloud work on the new repo:

1. `scripts/check.sh`: replace the placeholder with the repo's fast checks (Terraform `fmt -check` and `validate`, or ruff and pytest). Keep success output quiet. Run `bash scripts/check.sh; echo $?` and expect `0`.
2. `.github/workflows/ci.yml`: install the same tools in the `check` job from a hash-pinned file (`pip install --require-hashes -r requirements-ci.txt`). Keep the job free of `if:` conditions.
3. Rulesets are not copied from the template. Add a `main` ruleset that requires the `Check` status (plus the `scan` and `sast` checks), pinned to GitHub Actions, with no bypass actors.
4. Cloud environment setup script: install the same requirements, for example `pip install --require-hashes -r requirements-ci.txt`. Otherwise the Stop hook fails three times and gives up.
5. `.github/CODEOWNERS`: add the repo's dependency manifests and remove paths it doesn't have.
6. `REVIEW.md`: replace each `TODO` with this repo's worst failure, past breakages and generated files. Keep the 5-nit cap.

`.claude/settings.json` runs `.claude/hooks/on-stop.sh` (which runs `scripts/check.sh`) when a Claude cloud session ends a turn. Its deny rules stop Claude from editing the hook, the settings and `scripts/check.sh`, so edit those files yourself. The deny rules are a guardrail only (a shell command can still write the files); the required CI `Check` job is the real gate.
