# Pull Request Checklist

## Summary

Describe what changed and why.

- Change type: <!-- bug fix / feature / refactor / docs / infrastructure / provisioning / test -->
- Related issue or plan:
- AWS spend impact: <!-- none / possible / gated integration only / live range required -->

## Scope Review

- [ ] The PR is limited to the stated scope.
- [ ] Unrelated refactors, generated files, and metadata churn are excluded.
- [ ] Any generated artefacts are explained and can be regenerated.
- [ ] Any vendored third-party code changes are documented with upstream/source context.

## Automated Check Status

Verify all pull request checks have passed before requesting approval. If any item
is not applicable, explain why in the notes column.

| Check | Status | Notes |
|---|---|---|
| `terraform fmt/validate/test` | <!-- pass / fail / n/a --> | |
| `tflint` | <!-- pass / fail / n/a --> | |
| `trivy config` | <!-- pass / fail / n/a --> | |
| `checkov` | <!-- pass / fail / n/a --> | |
| `gitleaks` history and working tree scan | <!-- pass / fail / n/a --> | |
| Python unit tests | <!-- pass / fail / n/a --> | |
| PSScriptAnalyzer | <!-- pass / fail / n/a --> | |
| detect-secrets baseline check | <!-- pass / fail / n/a --> | |
| Relevant pre-commit hooks | <!-- pass / fail / n/a --> | |

## Threat Model

Every PR must be threat modelled at the level appropriate to its scope.

- [ ] Assets affected are identified. Examples: Terraform state, SSM parameters,
      ES credentials, artefact bucket, operator CIDR, VPC perimeter, attack tooling,
      telemetry indices, Beats configs, scenario manifests.
- [ ] Trust boundaries affected are identified. Examples: operator machine to range,
      CI to AWS via OIDC, EC2 host to S3/SSM, Windows/Linux host to Elasticsearch.
- [ ] Abuse cases and failure modes are considered.
- [ ] Network and infrastructure controls remain fail-closed.
- [ ] Intentional victim-host weakness is clearly separated from range-boundary
      security. Host-level weakness may be expected; public exposure, broad IAM,
      leaked secrets, or persistent AWS artefacts are not.
- [ ] Secrets are not introduced into source, logs, Terraform state, generated files,
      or test fixtures.
- [ ] Any new external download, package source, GitHub Action, or binary pin has a
      clear provenance and versioning story.

Threat model notes:

```text

```

## Security Scan Review

Review all CI security scan failures before approval.

- [ ] Failed security checks were reviewed for true positives and false positives.
- [ ] True positives were corrected before approval.
- [ ] False positives were documented next to the relevant code/config with a clear
      rationale, so the finding does not resurface without context.
- [ ] Suppressions are local, specific, and justified. No broad file-level or global
      suppression was added.
- [ ] Network-level findings are not suppressed. Open ingress, public S3 exposure,
      public snapshots/AMIs, unencrypted state/storage, over-broad IAM, and leaked
      secrets must be fixed.

Security scan notes:

```text

```

## Code Review Guidelines

Review the PR against the repo's engineering and security conventions.

- [ ] Terraform modules keep clear ownership boundaries and avoid unnecessary
      abstraction.
- [ ] IAM changes follow least privilege, with unavoidable wildcards documented.
- [ ] Security group, NACL, and operator CIDR changes preserve the range boundary.
- [ ] SSM remains the management path; no public SSH/RDP management path is added.
- [ ] Provisioning changes are idempotent or clearly documented when they are not.
- [ ] Beats, scenario, and telemetry changes preserve ECS-compatible fields expected
      by CrowdSentinel.
- [ ] Attack-generation changes use pinned, explicit, reviewed techniques/tests.
- [ ] Local execution of destructive Atomic Red Team content is not introduced.
- [ ] Tests or contract checks cover material behaviour changes.
- [ ] Documentation is updated when workflow, security model, or operator behaviour
      changes.

Reviewer notes:

```text

```

## Approval Gate

Do not approve this PR until:

- [ ] All required automated checks are passing or explicitly justified as not
      applicable.
- [ ] Threat modelling notes are complete for the change scope.
- [ ] Security scan failures are resolved or precisely documented as false positives.
- [ ] The PR has been reviewed against the code review guidelines above.
