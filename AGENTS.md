<!-- adev-adoption:start -->
# A-Dev adoption (fork working layer)

This fork develops under [A-Dev](https://github.com/scanalesespinoza/adev).
Read the synchronized copy [`ADEV.md`](ADEV.md) first: its 13 core principles
govern how work happens here. Do not edit it locally; update it from upstream
in its own PR.

Active profile: **`standard`** — R0 read-only and R1 reversible local writes
are autonomous within the agreed scope; R2 destructive actions need explicit
approval for that target; R3 external effects (push, open/merge PR, publish
images, any cloud or registry effect) need explicit approval for that action.
The user may authorize a set of effects for the current task; that
authorization never extends to merge, deployment, or other tasks.

Active overlays:

- [platform-operations](https://github.com/scanalesespinoza/adev/blob/main/overlays/platform-operations.md):
  container images, Kubernetes/Helm manifests, and CI/CD are this
  repository's core surface. Validate multi-document YAML separators, script
  ConfigMaps with a render or dry run, and executable bits on wrapper scripts.

Precedence (highest first): safety and platform constraints → the user's
explicit objective and boundaries → this repository's doctrine (the sections
below plus `ADEV.md`) → active overlays → selected skill → A-Dev defaults. A
lower layer may specialize a higher one, never silently weaken it. On
conflict, stop and ask.

Fork workflow rules:

- Everything lands in the fork's `main` through a pull request with checks
  green; no direct pushes, no force pushes.
- One objective per branch and PR, atomic Conventional Commits, English
  (upstream convention).
- Merge requires green CI **and** the user's approval; after merge, delete
  the source branch locally and remotely.
- Upstream-bound work (`os-santiago/ai-sdlc`) is cherry-picked or rebased
  onto upstream `main` in a fresh branch, so fork-only files (`ADEV.md`,
  this section, any fork workflow assets) never leak into upstream pull
  requests.
- Before opening or updating a pull request, run the
  [security review of the diff](https://github.com/scanalesespinoza/adev/blob/main/practices/engineering-baseline.md):
  no secrets, no sensitive infrastructure details, input validation at trust
  boundaries, fail-closed defaults preserved.

<!-- adev-adoption:end -->

# ai-sdlc agent guidance

`ai-sdlc` is a Kubernetes/OpenShift runtime with portable contracts under
`spec/`. GitHub Actions runtime code is removed; historical consumers are
preserved only by the `deprecated-github-actions-runtime-2026-11-14` tag.

## Scope

- `runtime/k8s/` is the only executable runtime in this repository.
- `spec/` defines portable policy and event contracts.
- GitHub Actions may validate repository quality/security and build/publish
  component images to Quay. They must not orchestrate AI-SDLC work. Do not restore
  AI-SDLC orchestration workflows, composite runtime actions, or their bootstrap.
- Keep credentials out of source control and deployment manifests.

## Working rules

- Use a focused branch and one reviewable pull request per change.
- Preserve Kubernetes/OpenShift security defaults: non-root containers,
  read-only filesystems where supported, least privilege, and explicit network
  policy.
- Keep component behavior bounded by timeouts, retry caps, and explicit
  escalation paths.
- Validate the changed Go and deployment surface before requesting review.

## Testing expectations

These rules come from repeated review findings in this repository. They apply to changed behavior. A typo or wording fix needs none of them.

- **Bug fixes** start with a test that fails for the reported reason.
- **Refusal guards** (installer preflight, delivery refusals, `init-manifest`/`quickstart` stops): test at the outermost entry point with only external tools stubbed. Name the side effects the refusal must not cause (writes, applies, builds, pulls) and assert their absence over the complete ordered trace of calls. Assert the diagnostics it must produce (logs, metrics, messages) separately. For batch operations, cover a refusal on the last item as well as the first.
- **Parsers, classifiers and heuristics** (scope checks, workflow scanning, retry signatures): a change may not add false accepts or false rejects compared with `main`, outside the cases it intends to fix. Check this against `main`, and against a reference parser where one exists, over generated mutations: spacing, quoting, escapes, indentation, case, malformed bytes. Report the counts. Refuse explicitly when an input can't be read with certainty.
- **Ownership logic** (leases, claims, takeovers): test both sides of each ownership check, and a paused holder as well as a dead one. Count external effects, not only the final state.
- **Time-sensitive logic:** move clocks forwards and backwards.
- **Asynchronous assertions:** give each one its own bounded wait.
- **Fault-injection mocks** must fail only the step under test. A mock that also fakes success elsewhere, for example by marking a process as exited, hides the failure.
- **CI must actually run new coverage.** Name the workflow job that runs a new test, benchmark or lint. A test that no job invokes is not coverage.
- **Interface changes:** check all callers and test doubles, update the affected ones, and run the relevant suite. For runtime changes follow the validation in [CONTRIBUTING.md](CONTRIBUTING.md), including the database-backed fixtures and their skips.
- **Historical migration fixtures** pin their source migration count. Only tests about the latest migration may use offsets from the end of the catalog.

## Validation

```bash
cd runtime/k8s
go build ./...
go vet ./...
go test ./...
```

Use Kustomize or Helm rendering checks for deployment-manifest changes. Run
container builds only when the change affects an image or build contract.
