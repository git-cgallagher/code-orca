# The code-orca-runtime container image

`ghcr.io/git-cgallagher/code-orca-runtime:<version>` is the execution environment code-orca is meant to run in:
one image holding the orchestrator plus every tool its steps call, at exact versions, for `linux/amd64` and
`linux/arm64`. `codeorca doctor` checks a running environment against a project's `runtime:` block and fails
closed on any mismatch.

The package is public so CI and `bin/codeorca` can pull it without credentials, not because it is offered for
outside use: it is built for Chris's own code-orca projects, with no support or stability promise. Being public
is also why the build refuses fixable critical vulnerabilities (Terraform moved from 1.14.7 to 1.17.1 for that).

## What is in it, and why

| Layer | Source | Why |
|---|---|---|
| Base | `ghcr.io/git-cgallagher/ansible-runtime` (the Dockerfile's literal `FROM … AS pinned-base` line, which `BASE_IMAGE` defaults to; pinned by tag **and** multi-arch index digest) | Debian 13 trixie, Python 3.13, ansible-core and the shared collections. Layered on, not forked, so the estate has one source of truth for Ansible and Python pins (`/usr/share/ansible-runtime/constraints.txt`). Runs as root deliberately, as the base does: the forwarded ssh-agent socket and the Docker socket need it. Entrypoint is the base's `tini`. |
| Terraform | the HashiCorp release zip (`TF_VERSION`), GPG-verified against HashiCorp's key (fingerprint `C874 011F 0AB4 0511 0D02 1055 3436 5D94 72D7 468F`) and its `SHA256SUMS` | Not the `hashicorp/terraform` image: it ships no `LICENSE.txt`, and BSL 1.1 wants the license to travel with the binary. The license is installed at `/usr/share/licenses/terraform/LICENSE.txt`. The image is labelled `org.opencontainers.image.licenses="MIT AND BUSL-1.1 AND GPL-3.0-or-later"`: the main components (code-orca and PowerShell MIT, Terraform BUSL-1.1, ansible-core and ansible-lint GPL-3.0-or-later); the base's collections and Debian packages carry their own licenses, which the SBOM attestation lists. |
| PowerShell | Microsoft's apt repo for Debian 13 (`packages-microsoft-prod.deb`), `powershell=<PWSH_VERSION>-1.deb`, on both arches | The `powershell` helper step and `codeorca lint powershell`. Pinned to the 7.6 LTS line (7.4 and 7.5 are end of life). Trixie's apt rejects Microsoft's legacy `microsoft.asc` key, so the repo comes from the `.deb`. |
| PSScriptAnalyzer | PowerShell Gallery, `PSSA_VERSION`, `Install-PSResource -Scope AllUsers` | `codeorca lint powershell`. The smoke test proves it with `Invoke-ScriptAnalyzer` (`Get-InstalledPSResource` reports nothing even after a good install). |
| code-orca | this repository, installed under the base's constraints | So the orchestrator can never upgrade a package ansible-core or the collections rely on. |

The exact pins live in `container/Dockerfile` (ARG defaults) and `container/requirements/`; this page does not
repeat them, so it cannot go stale. `docker inspect` on an image shows its labels (`org.opencontainers.image.version`
is `sha-<short>` for every CI build, a release included, since a release promotes main's images unchanged, and `dev`
for a local one; `…revision` is the commit). A release's `X.Y.Z` is its tag and the index annotation
`org.opencontainers.image.version` (`docker buildx imagetools inspect --raw <image>:X.Y.Z`);
`codeorca doctor --lock` prints the versions it observes.

## Build and smoke-test locally

From the repository root (the whole checkout is the build context, filtered by `.dockerignore`):

```bash
docker buildx build -f container/Dockerfile --target runtime --load -t code-orca-phase4-local:test .
docker run --rm -v "$PWD":/work -w /work code-orca-phase4-local:test bash container/tests/smoke.sh
git status --porcelain   # must print nothing: the smoke test leaves the checkout clean
```

The smoke test needs no network beyond what the reference project needs (none) and exits 0 on success. The
build arguments `BASE_IMAGE` (default: the `pinned-base` stage), `TF_VERSION`, `PWSH_VERSION` and `PSSA_VERSION`
have defaults in the Dockerfile; pass `--build-arg` only to try a bump (`BASE_IMAGE=<image>@sha256:<digest>`).
`IMAGE_VERSION` and `IMAGE_REVISION` only set labels (CI passes them; a local build is labelled `dev`).

- **Apple silicon builds `linux/arm64` natively; that is the only architecture to verify locally.** amd64
  emulation (binfmt) is broken on this Mac and is deliberately not being reinstalled; CI builds and tests amd64
  on a native runner.
- Docker Desktop on this Mac is shared with other workloads: never stop, restart or prune it. Remove only what
  you created (`docker rmi code-orca-phase4-local:test`).

## Run it: `bin/codeorca`

`bin/codeorca` is the local launch wrapper (its header comment is the authoritative list of what it mounts and
passes). It runs `codeorca "$@"` in the image with the current directory at `/work`:

```bash
aws-vault exec <profile> -- bin/codeorca run plan-only -p codeorca.yaml
CODEORCA_IMAGE=ghcr.io/git-cgallagher/code-orca-runtime:X.Y.Z bin/codeorca doctor
```

- **Credentials by name only.** `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
  `AWS_CREDENTIAL_EXPIRATION`, `AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_PROFILE` (each only when set), every
  `CODEORCA_*` (the redaction key included) and every `TF_VAR_*` go on `docker run -e NAME`: Docker copies the
  value from the calling shell, so no value is on the argv (`ps`, shell history) and nothing is written to disk.
  Never `--env-file`. The values are still visible in `docker inspect` while the container lives (an accepted
  residual: short-lived STS, `--rm`, single-user machine).
- **The wrapper never runs aws-vault.** The caller wraps it, as above. aws-vault's `--ecs-server` cannot serve a
  container (SDKs refuse non-loopback credential URLs).
- **`AWS_PROFILE` caution:** no `~/.aws` is mounted, so a profile name passed into the container refers to a
  profile that does not exist there; unset it in the calling shell unless the image is meant to see it.
- **`-it` only when stdin and stdout are both terminals.** A human at a terminal can answer a gate or
  `codeorca resume --approve`; an agent or a pipe gets no TTY, so the gate stops the run at exit 3 and resume
  refuses. That is the approval invariant, not a limitation.
- **The Docker socket is mounted only with `CODEORCA_DOCKER_SOCKET=1`** (it is host-root-equivalent; only
  Molecule or `community.docker` need it).
- ssh agent (Docker Desktop's `/run/host-services/ssh-auth.sock` on macOS, `$SSH_AUTH_SOCK` on Linux),
  `~/.ssh/known_hosts` read-only, and `~/.terraform.d/plugin-cache` (created if absent) are mounted.
- **Everything must live under `$PWD`**, the only tree mounted. An absolute `-p`/`--project` under `$PWD` is
  rewritten to the relative path the container sees; a project file outside it is refused (exit 64). For `run`,
  `resume`, `drift`, `render`, `summary` and `runs`, a project whose `state_dir` or `specs_dir` is absolute or
  leaves `$PWD` is refused too (exit 64): codeorca would write the run dir or specs into the container's own
  filesystem, `--rm` would delete them, and a run stopped at a gate could never be resumed. codeorca's parser
  takes no abbreviated options (`--proj` is an error), so the wrapper always sees the project file codeorca uses.
- **The image runs as root.** On Linux with rootful Docker, files it writes under `$PWD` are root-owned; after the
  run a second container chowns back to the caller the **root-owned** files (`find -P … -uid 0 -exec chown -h`)
  under the project's state dir (the first component of `state_dir` below the project root, normally
  `.codeorca`) and `specs_dir`, nothing else: never the project root itself (`specs_dir: .`), never through a
  symlink, never a path that is absolute or leaves the project root. Skipped for a root caller, under rootless
  Docker or Podman (`docker info --format '{{json .}}'` reports Docker's `name=rootless` security option or
  Podman's `"rootless":true`: container root is the caller there, so a chown would hand the files to a subordinate
  uid; both shapes are tested with a fake `docker`, never against a real rootless engine), and when the run
  container never started. Terraform's own
  working files (`.terraform/`, `.terraform.lock.hcl`) and the plugin cache stay root-owned on rootful Linux. On
  Docker Desktop for macOS files already show as the caller's.
- **Exit codes:** codeorca's (0, 1 failed, 2 drift, 3 waiting at a gate), whatever the chown does; docker's
  125/126/127 when the run container could not start; 64 when the wrapper refuses its arguments or the project's
  paths; 69 when the `docker` CLI is missing or the daemon cannot be reached (checked with `docker info` first).
- `HOME` unset or empty: the `known_hosts` and plugin-cache mounts are skipped (the image has its own empty cache).
- The image defaults to `:latest`. Set `CODEORCA_IMAGE` to the same image as the project's `runtime.image` so
  `codeorca doctor` checks the image you meant.

## CI and releases (`.github/workflows/image.yml`)

| Trigger | Builds + smoke + scan | Pushes |
|---|---|---|
| pull request (every PR: no path filter, so the checks can be required) | amd64 + arm64 | nothing |
| push to `main` (every push: no path filter, and no main run is cancelled for another, so every main commit whose run passed has a `:sha-<short>` a release can promote) | amd64 + arm64 | `:sha-<short>`, attested first; then `:main` when the commit moves it forward (below) |
| weekly schedule (Monday 07:00 UTC, on `main`) | amd64 + arm64 (grype with a fresh vulnerability database) | `:main` only, when the commit moves it forward (else nothing), never a release tag. Not a Debian update: the base is pinned by digest and the layers come from the cache, so the image changes only when the base digest is bumped (Dependabot's `docker` entry) |
| manual run (`workflow_dispatch`) | amd64 + arm64 (nothing on a tag) | `:main` on `main`, when the commit moves it forward; nothing on any other branch or tag |
| tag push `v*` (the `release` job) | nothing: promotes main's `:sha-<short>` | `:X.Y.Z`; `:X.Y` and `:latest` only when it is the highest counted release of its line / overall |

Each architecture builds on its own native runner (`image (amd64)` on `ubuntu-24.04`, `image (arm64)` on
`ubuntu-24.04-arm`), loads the image, runs the smoke test from the checkout, checks the checkout is still clean,
and scans with grype (amd64, failing on a fixable critical finding). "Still clean" is `git status --porcelain --ignored`:
the checkout is fresh, so even an ignored path a misdirected run would write (`examples/reference/.codeorca`, `specs`)
fails the job. Outside pull requests each pushes its image
by digest; the `manifest` job joins the two digests under the tags, then attaches build provenance
(`actions/attest-build-provenance`) and an SPDX SBOM (`anchore/sbom-action` + `actions/attest-sbom`) to the
multi-arch index, both pushed to the registry. `image (amd64)` and `image (arm64)` are required checks on the
"main protection" ruleset (since 2026-11-04), next to `test`; do not rename them.

**No main run is cancelled for another; `:main` moves only forward.** GitHub keeps at most one pending run per
concurrency group and cancels it when another run joins, so a single main group would cancel a pending push run
whenever three main runs met, and that commit would never get its `:sha-<short>`. Each run on `main` therefore has
a group of its own (`image-main-run-<run id>`); pull requests, tags and other branches keep one group per ref. Main
runs can now overlap and finish out of order, so right before it writes `:main` the `manifest` job asks
`.github/ci/main-moves-forward.sh` (from a full-history checkout) whether `:main` may move to its commit: yes when
the commit is `main`'s head at that moment, or is the commit `:main` holds (its images'
`org.opencontainers.image.revision` label) or a descendant of it; no otherwise. A `:main` the registry reports as
"not found", or whose label is missing or names a commit the checkout lacks, proves nothing: then only the head
moves it.

A push writes its `:sha-<short>` first, reads it back (no other run writes that tag) and attests that index digest;
only then does it ask about `:main`, and it writes `:main` from the same two images, which gives the same index
digest (the weekly runs re-create `:main` from the same two digests and get the same index). Nothing about `:main`
can cost a push its `:sha-<short>`. A scheduled or manual run writes only `:main`, so it asks first, and attests
`:main` only while it still lists that run's two images; one on a commit `:main` has moved past publishes nothing
and attests nothing. An API or registry error in the check, or in writing `:main` after a push, leaves `:main` where
it is with a warning, and the run stays green: a red push run would block that commit's release
(`main-runs-green.sh`) over a tag the next main run moves anyway. A failure writing, reading back or attesting
`:sha-<short>` fails the run: within a day, re-run the failed jobs; after that, re-run all jobs (the image jobs keep
their digest artifacts for 1 day, `retention-days: 1`). A scheduled or manual run that cannot write or read back
`:main`, or attest it, fails too, which blocks nothing: releases look only at push runs. The check and the `:main`
write are a few seconds apart: two main runs whose `manifest` jobs meet in those seconds can still leave `:main` on
the older of their two commits, until the next main run (the weekly one at the latest) moves it on.

**Releasing X.Y.Z:**

1. In a PR, set `version = "X.Y.Z"` in `pyproject.toml` (and the CHANGELOG), and point
   `examples/reference/codeorca.yaml`'s `runtime.image` at the new tag. Merge it.
   `codeorca --version` reads the installed package's metadata, so `pyproject.toml` is the only version source.
2. Wait until `main`'s `ci` and `image` runs for the commit you will tag have passed (`image` publishes its
   `:sha-<short>`). Any later `main` commit works as long as pyproject still says `X.Y.Z`. If that commit's image
   run failed or was cancelled by hand, re-run it: within a day, re-run the failed jobs; after that, re-run all jobs
   (the image jobs keep their digest artifacts for 1 day). Its `manifest` job publishes the commit's `:sha-<short>`
   and moves `:main` only forward, so an old commit's re-run leaves `:main` alone. That holds only for main runs of
   commits that include the forward check (`.github/ci/main-moves-forward.sh`): a main image run of an older commit
   still writes `:main` unconditionally, so never re-run one (for example 0906450's push run 42292488792 and its
   weekly runs, or the runs for 562d946 and 35edd26). Or tag a later green commit.
3. Tag that commit and push only that tag: `git tag -a vX.Y.Z <sha> -m "vX.Y.Z"`, `git push origin vX.Y.Z`
   (never `--tags`). Chris pushes it, or an agent on his in-session instruction naming the version (AGENTS.md,
   "Release tags").
4. The `release` job builds nothing. In order, it checks:
   - `.github/ci/release-check.sh`: the tag is a strict `vX.Y.Z` (no `rc`/`-rc.1`/`+build` suffix), equals
     `pyproject.toml`'s version, and its commit is on `origin/main`;
   - `.github/ci/main-runs-green.sh`: `main`'s own push runs of `ci.yml` and `image.yml` for that commit completed
     with success. It asks the Actions runs API for `event=push&branch=main`, not the commit's check runs, which
     would also list this tag run's own jobs;
   - `.github/ci/release-source.sh`: `:sha-<short>` is an index of exactly linux/amd64 + linux/arm64 whose images'
     `org.opencontainers.image.revision` label is the full commit;
   - a grype scan of the promoted amd64 image (fixable critical findings) against today's database, since main may
     have scanned it long before the tag;
   - `.github/ci/counted-releases.sh` + `release-check.sh`: whether the release moves `:latest` (the highest
     counted `vX.Y.Z`) and `:X.Y` (the highest counted `vX.Y.*`). A tag on `main` counts unless its `:X.Y.Z` is
     absent AND its own run completed without success, so neither a backport, two tags pushed together (each run
     still sees the other as a release), nor a stray tag whose run failed moves them backwards;
   - `.github/ci/refuse-overwrite.sh`: an existing `:X.Y.Z` is never re-pointed. Only a registry "not found" counts
     as absent. A re-run of the same release (same two platform digests: the tags went out, then an attestation
     failed) carbon-copies the existing index and attests again.
5. It then writes a new index over main's two platform images, annotated with `org.opencontainers.image.version`
   = `X.Y.Z`, `revision` and `source`, tags it `:X.Y.Z` (+ `:X.Y`, `:latest`), and attests provenance and an SPDX
   SBOM on that index digest. The platform images are byte-for-byte what `main` tested; their own config labels
   still say `version=sha-<short>`, the index annotation carries `X.Y.Z`.

**If the tag run fails:** a check that ran too early (step 2's runs still in progress) passes on a re-run of the
tag's run once `main` is green. Anything else: the version is not released; fix it on `main`, bump to the next
patch version, and tag again. A published `:X.Y.Z` is never re-pointed either: a broken release is fixed by
releasing the next version.

**Release tags on GitHub** (since 2026-11-06; verified with a throwaway ruleset on `rulesettest-*` tags that
creating a tag under a no-bypass `update`/`deletion` ruleset works and moving or deleting one is refused, by git
and by the API):

| Ruleset | Id | Rules on `refs/tags/v*`, `refs/tags/v*/**` | Bypass |
|---|---|---|---|
| release tags: create | `26724521` | creation | repository admin role, `always` |
| release tags: locked | `26724524` | update, deletion, non-fast-forward | none (binds the admin too) |

GitHub cannot tell Chris from his agents (they use his credentials), so "create" stops everyone else (the Actions
token, Dependabot, Renovate and other apps, deploy keys, any future collaborator) and the agent rule in AGENTS.md is
the boundary for agents. GitHub's tag-name pattern rule is Enterprise-only: `release-check.sh` stays the format
check. Bypass is per ruleset, hence two. **Removing a wrong tag** is Chris's alone: set "release tags: locked" to
disabled, delete the tag, set it back to active:

```bash
gh api -X PUT repos/git-cgallagher/code-orca/rulesets/26724524 -f enforcement=disabled
git push origin :refs/tags/vX.Y.Z
gh api -X PUT repos/git-cgallagher/code-orca/rulesets/26724524 -f enforcement=active
```

A wrong tag whose run failed published nothing, so this is git-only. Do it promptly: a stray `vX.Y.Z` holds that
version's name. These rulesets are code-orca's only: the sibling repos create their release tags from the Actions
token, which "create" would block.

## Pull and verify

```bash
docker pull ghcr.io/git-cgallagher/code-orca-runtime:X.Y.Z
digest=$(docker buildx imagetools inspect ghcr.io/git-cgallagher/code-orca-runtime:X.Y.Z --format '{{json .Manifest.Digest}}' | tr -d '"')
gh attestation verify "oci://ghcr.io/git-cgallagher/code-orca-runtime@$digest" --owner git-cgallagher
# the SBOM attestation (syft writes SPDX 2.3):
gh attestation verify "oci://ghcr.io/git-cgallagher/code-orca-runtime@$digest" --owner git-cgallagher \
  --predicate-type https://spdx.dev/Document/v2.3
```

Verify the index digest (what `imagetools inspect` prints), which is what the attestations name. A release's
provenance records the tag run that promoted it (`--source-ref refs/tags/vX.Y.Z --signer-workflow
git-cgallagher/code-orca/.github/workflows/image.yml` both hold); the build itself is `main`'s run, whose
provenance sits on the `:sha-<short>` index. The SBOM
describes the `linux/amd64` image (syft resolves the index to the runner's platform); both architectures are
built from the same pins. Pin consumers by tag and digest: `code-orca-runtime:X.Y.Z@sha256:...`.

## GHCR package visibility

The package came out **public** on its first push from `main` (2026-11-04: an anonymous token and manifest fetch
of `:main` returned 200, with no manual step), although GitHub's documentation says a newly published package
starts private. Why is unconfirmed; the likely reason is that the package is linked to this public repository
(the image's `org.opencontainers.image.source` label) and took its visibility. Check it anonymously after any
change to the package (this leaves any GHCR login alone); anything but 200 means it is private:

```bash
t=$(curl -fsS "https://ghcr.io/token?scope=repository:git-cgallagher/code-orca-runtime:pull" | python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $t" \
  -H 'Accept: application/vnd.oci.image.index.v1+json' https://ghcr.io/v2/git-cgallagher/code-orca-runtime/manifests/main
```

For a personal account only the owner can change visibility, in the UI: GitHub, Your profile, Packages,
`code-orca-runtime`, Package settings, Danger Zone, Change visibility. While private, the pipeline itself still
works (it logs in with `GITHUB_TOKEN`); anonymous pulls (`bin/codeorca` on a machine without a GHCR login) do not.

ansible-runtime's package is public today (an anonymous token and manifest fetch for `:1.3.0` succeeded on
2026-11-03), but its AGENTS.md, README and CHANGELOG do not record how or when it was made public, so whether
that took the same manual step is not documented there.

## Bumping a pin

All bumps go through a PR; the image workflow's two jobs prove the result on both architectures.

**The base.** The Dockerfile names the base on a literal, digest-pinned stage
(`FROM ghcr.io/git-cgallagher/ansible-runtime:X.Y.Z@sha256:<index digest> AS pinned-base`) and the `BASE_IMAGE`
argument defaults to that stage (`ARG BASE_IMAGE=pinned-base` before the first `FROM`, then
`FROM ${BASE_IMAGE} AS base`). Dependabot's docker updater reads only literal `FROM` lines, so the `docker` entry
in `.github/dependabot.yml` (directory `/container`) opens the bump PR for this line; a local build can still
override it with `--build-arg BASE_IMAGE=<ref>`. A base bump can move any Python pin and the reference project's
`runtime:` block (`ansible_core`, `python`): rerun `container/requirements/lock.sh` and the smoke test in the same
PR. To bump by hand: `docker buildx imagetools inspect ghcr.io/git-cgallagher/ansible-runtime:<ver>` prints the
index digest to paste into that `FROM` line.

**Terraform (`TF_VERSION`).** Change it together with `.github/workflows/ci.yml`'s `terraform_version`, the
reference project's `runtime.terraform`, and the captured fixtures (`tests/fixtures/terraform/regenerate.py`):
the tests and the image must agree. The Dockerfile re-verifies the new zip against HashiCorp's key and
`SHA256SUMS`; nothing else needs to change.

**PowerShell (`PWSH_VERSION`).** Stay on 7.6.x. The newest 7.6.x must exist for both architectures in Microsoft's
Debian 13 index:

```bash
for a in amd64 arm64; do
  curl -fsSL "https://packages.microsoft.com/debian/13/prod/dists/trixie/main/binary-$a/Packages" |
    awk '/^Package: /{p=$2} /^Version: /{if (p == "powershell") print $2}' | sort -V | tail -n1
done   # e.g. 7.6.9-1.deb for both (2026-11-03); PWSH_VERSION is the part before -1.deb
```

Update the reference project's `runtime.pwsh` only when the line changes (it is `7.6.*`).

**PSScriptAnalyzer (`PSSA_VERSION`).** The new version must be on the PowerShell Gallery; the smoke test's
`Invoke-ScriptAnalyzer` run proves the install.

**Actions in `image.yml`.** Dependabot's `github-actions` entry bumps the SHA and its `# vX.Y.Z` comment
together.
