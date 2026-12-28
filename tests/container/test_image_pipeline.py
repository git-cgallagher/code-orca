"""Static checks on container/Dockerfile and .github/workflows/image.yml for rules nothing else can test locally.

The image is built and published only in CI (amd64 is never built on this Mac), so these pin the review fixes:
the label build-args never rebuild layers, a tag never builds (a release only promotes main's tested image), no
main run is cancelled for another, a push's :sha-<short> is written and attested before anything decides about
:main, and :main moves only forward. The manifest job, which never runs on a PR, also runs here step by step against
a fake ``docker`` and ``gh``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from ruamel.yaml import YAML

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "container" / "Dockerfile").read_text()
WORKFLOW = YAML(typ="safe").load((ROOT / ".github" / "workflows" / "image.yml").read_text())


def runtime_stage() -> list[str]:
    stage = DOCKERFILE[DOCKERFILE.index("FROM base AS runtime") :]
    # instruction keywords at the start of a line (continuations are indented)
    return [m[1] + " " + m[2] for m in re.finditer(r"^([A-Z]+) (.*)$", stage, re.M)]


def steps(job: str) -> list[dict]:
    return WORKFLOW["jobs"][job]["steps"]


def step(job: str, name: str) -> dict:
    (s,) = [s for s in steps(job) if s.get("name") == name]
    return s


def test_label_args_are_declared_after_the_last_run():
    instr = runtime_stage()
    last_run = max(i for i, x in enumerate(instr) if x.startswith("RUN "))
    for arg in ("IMAGE_VERSION", "IMAGE_REVISION"):
        (i,) = [i for i, x in enumerate(instr) if x.startswith(f"ARG {arg}=")]
        assert i > last_run, f"ARG {arg} before a RUN rebuilds that layer for every new value"


def test_labels():
    assert 'org.opencontainers.image.version="${IMAGE_VERSION}"' in DOCKERFILE
    assert 'org.opencontainers.image.revision="${IMAGE_REVISION}"' in DOCKERFILE
    licenses = re.search(r'org\.opencontainers\.image\.licenses="([^"]+)"', DOCKERFILE)[1]
    assert set(licenses.split(" AND ")) >= {"MIT", "BUSL-1.1", "GPL-3.0-or-later"}  # ansible-core, ansible-lint


def test_both_build_steps_pass_the_same_label_build_args():
    build = step("image", "Build")["with"]
    push = step("image", "Push by digest")["with"]
    assert build["build-args"] == push["build-args"]  # identical inputs: the push is all cache hits
    names = {line.split("=", 1)[0] for line in build["build-args"].splitlines() if line}
    assert names == {"IMAGE_VERSION", "IMAGE_REVISION"}  # never a pin: the ARG defaults are the pins


def test_clean_checkout_check_sees_ignored_files():
    assert "git status --porcelain --ignored" in step("image", "The smoke test left the checkout clean")["run"]


def test_jobs_split_by_ref():
    # A tag never builds: the build and :main/:sha jobs skip tag refs, and only a tag PUSH releases (a manual run on
    # a tag would otherwise publish whatever that ref's workflow file says).
    assert WORKFLOW["jobs"]["image"]["if"] == "${{ !startsWith(github.ref, 'refs/tags/') }}"
    jobs = WORKFLOW["jobs"]
    assert jobs["manifest"]["if"] == "github.event_name != 'pull_request' && github.ref == 'refs/heads/main'"
    assert WORKFLOW["jobs"]["release"]["if"] == "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/')"
    assert "refs/tags" not in WORKFLOW["env"]["PUBLISH"]


def test_every_main_push_builds_and_every_v_tag_runs():
    push = WORKFLOW["on"]["push"]
    assert "paths" not in push  # a release promotes the commit's :sha-<short>, so every main commit needs one
    assert push["tags"] == ["v*"]  # a malformed v* tag fails release-check loudly


def test_no_main_run_is_cancelled_for_another():
    # GitHub keeps one PENDING run per concurrency group and cancels it when another run joins: with one main group,
    # a third main run would cancel a pending push run, whose commit would never get the :sha-<short> a release needs.
    # Every main run (push, schedule, manual) gets its own group; PRs, tags and other branches keep one per ref.
    concurrency = WORKFLOW["concurrency"]
    assert concurrency["group"] == (
        "image-${{ github.ref == 'refs/heads/main' && format('main-run-{0}', github.run_id) || github.ref }}"
    )
    assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"
    assert "queue" not in concurrency  # `queue: max` may not be combined with cancel-in-progress (PRs need it)
    assert "concurrency" not in WORKFLOW["jobs"]["manifest"]  # a job-level group would cancel a pending job instead


ATTESTATIONS = ("Attest build provenance", "SBOM (SPDX)", "Attest the SBOM")
SCHEDULED_CHECK = "Does this scheduled or manual run move :main forward"
CREATE = "Create the multi-arch manifest"
PUSH_CHECK = "Does this push move :main forward"
MOVE_MAIN = "Move :main to this push's image"


def test_main_moves_only_forward():
    # A push writes, reads back and attests its :sha-<short> before anything decides about :main, and asks right
    # before writing :main; a scheduled or manual run writes only :main, so it asks first.
    manifest = steps("manifest")
    assert manifest[0]["uses"].startswith("actions/checkout@")
    assert manifest[0]["with"] == {"persist-credentials": False, "fetch-depth": 0}  # main's history, for the ancestry
    names = [s.get("name") for s in manifest]
    assert names[names.index(SCHEDULED_CHECK) :] == [SCHEDULED_CHECK, CREATE, *ATTESTATIONS, PUSH_CHECK, MOVE_MAIN]
    for name, id_, op in ((SCHEDULED_CHECK, "forward_scheduled", "!="), (PUSH_CHECK, "forward_push", "==")):
        check = step("manifest", name)
        assert (check["id"], check["if"]) == (id_, f"github.event_name {op} 'push'")
        assert check["run"] == '.github/ci/main-moves-forward.sh "$IMAGE" "$GITHUB_SHA"'
    assert "if" not in step("manifest", CREATE)  # a push always gets its :sha-<short>
    assert step("manifest", CREATE)["env"] == {"MAIN": "${{ steps.forward_scheduled.outputs.main }}"}
    assert step("manifest", MOVE_MAIN)["if"] == "steps.forward_push.outputs.main == 'true'"


def test_the_manifest_job_attests_only_its_own_index():
    digest = "${{ steps.create.outputs.digest }}"
    for name in ATTESTATIONS:
        assert step("manifest", name)["if"] == "steps.create.outputs.digest != ''"
    assert step("manifest", "Attest build provenance")["with"]["subject-digest"] == digest
    assert step("manifest", "SBOM (SPDX)")["with"]["image"] == "${{ env.IMAGE }}@" + digest
    assert step("manifest", "Attest the SBOM")["with"]["subject-digest"] == digest


def test_the_sha_tag_is_the_one_a_release_promotes():
    assert "tag=$IMAGE:sha-${GITHUB_SHA::7}" in step("manifest", CREATE)["run"]
    assert "src=$image:sha-${commit::7}" in (ROOT / ".github" / "ci" / "release-source.sh").read_text()


# ------------------------------------------------------------------------------------ the manifest job, step by step
# The manifest job runs only on main, never on a PR, so these tests walk its steps the way the runner does. An `if:`
# must be `<name> == '<literal>'` or `!=`, and a `${{ }}` one the job uses: anything else fails the test, so a changed
# step updates the walk too. `uses:` steps are recorded with their inputs (the checkout, the artifact download, buildx
# and the login need nothing here: the two digests are in place). `run:` steps run the way GitHub runs a `run:` with no
# `shell:` (`bash -e <file>`, no pipefail), in a throwaway checkout of main's history, against a fake ``gh`` and a fake
# ``docker buildx imagetools`` whose registry is a JSON file. The first failing step ends the job: the steps after it
# are skipped, as GitHub's implicit `success()` does.
IMAGE = WORKFLOW["env"]["IMAGE"]
MAIN = f"{IMAGE}:main"
OURS = {"sha256:" + "a" * 64: "linux/amd64", "sha256:" + "b" * 64: "linux/arm64"}  # this run's two platform images
OURS_INDEX = "sha256:" + hashlib.sha256(" ".join(OURS).encode()).hexdigest()  # the index the fake makes of them
OTHER = "sha256:" + "f" * 64  # the index :main holds before the job runs
STEP_KEYS = {"name", "id", "if", "uses", "with", "env", "run", "working-directory"}  # what the walk models

# ``create`` makes an index of its two sources (its digest hashes the source list: the same two images give the same
# index, as buildx does) and points each -t tag at it; ``inspect`` answers the four shapes the job and the scripts ask
# for. FAKE_FAIL lists tags and refs the registry errors on (create and inspect); FAKE_MOVE names a tag a newer run
# points at FAKE_OTHER right after each create.
FAKE_DOCKER = (
    f"#!{sys.executable}\n"
    + """
import hashlib, json, os, sys
assert sys.argv[1:3] == ["buildx", "imagetools"], sys.argv
path = os.environ["FAKE_REGISTRY"]
reg = json.load(open(path))
cmd, args = sys.argv[3], sys.argv[4:]
failing = os.environ.get("FAKE_FAIL", "").split()


def die(message):
    print("ERROR: " + message, file=sys.stderr)
    sys.exit(1)


if cmd == "create":
    tags = [args[i + 1] for i, a in enumerate(args) if a == "-t"]
    sources = [a for i, a in enumerate(args) if a != "-t" and (i == 0 or args[i - 1] != "-t")]
    if set(tags) & set(failing):
        die("failed to push: 503 Service Unavailable")
    images = [s.split("@", 1)[1] for s in sources]
    assert len(images) == 2 and all(i in reg["images"] for i in images), sources
    digest = "sha256:" + hashlib.sha256(" ".join(images).encode()).hexdigest()
    reg["indexes"][digest] = images
    reg["tags"].update(dict.fromkeys(tags, digest))
    if os.environ.get("FAKE_MOVE"):
        reg["tags"][os.environ["FAKE_MOVE"]] = os.environ["FAKE_OTHER"]
    reg["created"].append(tags)
    json.dump(reg, open(path, "w"))
    sys.exit(0)
assert cmd == "inspect", sys.argv
raw = "--raw" in args
args = [a for a in args if a != "--raw"]
fmt = args[args.index("--format") + 1] if "--format" in args else None
ref = args[0]
if ref in failing:
    die("failed to do request: 503 Service Unavailable")
digest = ref.split("@", 1)[1] if "@" in ref else reg["tags"].get(ref)
if digest not in reg["indexes"]:
    die(ref + ": not found")
platforms = {reg["images"][i]["platform"]: i for i in reg["indexes"][digest]}
if fmt == "{{json .Manifest.Digest}}":
    print(json.dumps(digest))
elif fmt == "{{json .Image}}":
    label = lambda i: {"org.opencontainers.image.revision": reg["images"][i]["revision"]}
    print(json.dumps({p: {"config": {"Labels": label(i)}} for p, i in platforms.items()}))
elif raw:
    split = lambda p: dict(zip(("os", "architecture"), p.split("/")))
    print(json.dumps({"manifests": [{"digest": i, "platform": split(p)} for p, i in platforms.items()]}))
else:
    assert fmt is None, sys.argv
    print("Name: " + ref)
"""
)
# ``gh api`` for main's head only (main-moves-forward.sh); FAKE_GH_ERROR makes it fail as an API error would.
FAKE_GH = (
    f"#!{sys.executable}\n"
    + """
import os, sys
assert sys.argv[1:] == ["api", "repos/o/r/git/ref/heads/main", "--jq", ".object.sha"], sys.argv
if os.environ.get("FAKE_GH_ERROR"):
    print("gh: HTTP 502: Bad Gateway", file=sys.stderr)
    sys.exit(1)
print(os.environ["FAKE_HEAD"])
"""
)
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
}
CAPTURE = {"check": True, "capture_output": True, "text": True, "timeout": 60}
BASH = pytest.mark.skipif(sys.platform == "win32", reason="bash; not run on Windows")


def value(expr: str, ctx: dict) -> str:
    if m := re.fullmatch(r"steps\.(\w+)\.outputs\.(\w+)", expr):
        return ctx["outputs"].get(m[1], {}).get(m[2], "")  # a skipped step's outputs are empty
    known = {
        "github.event_name": ctx["event"],
        "github.token": "fake-token",
        "github.actor": "fake-actor",
        "secrets.GITHUB_TOKEN": "fake-token",
        "env.IMAGE": IMAGE,
        "runner.temp": ctx["temp"],
    }
    assert expr in known, f"the walk does not know the expression {expr!r}"
    return known[expr]


def render(text, ctx: dict) -> str:
    return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", lambda m: value(m[1], ctx), str(text))


def condition(expr: str, ctx: dict) -> bool:
    m = re.fullmatch(r"([\w.]+) (==|!=) '([^']*)'", expr)
    assert m, f"the walk does not know the condition {expr!r}"
    return (value(m[1], ctx) == m[3]) == (m[2] == "==")


class ManifestJob:
    """The manifest job, walked step by step in a throwaway checkout of a three-commit main (``commits``, oldest
    first) over a fake registry."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.workspace = tmp_path / "workspace"  # the job's checkout: main's history, and this repository's .github/ci
        self.workspace.mkdir()

        def git(*args):
            proc = subprocess.run(["git", "-C", str(self.workspace), *args], env=os.environ | GIT_ENV, **CAPTURE)
            return proc.stdout.strip()

        git("init", "-q", "-b", "main")
        self.commits = []
        for i in (1, 2, 3):
            git("commit", "-q", "--allow-empty", "-m", f"c{i}")
            self.commits.append(git("rev-parse", "HEAD"))
        (self.workspace / ".github").mkdir()
        (self.workspace / ".github" / "ci").symlink_to(ROOT / ".github" / "ci")
        self.fakebin = tmp_path / "fakebin"
        self.fakebin.mkdir()
        for name, body in (("docker", FAKE_DOCKER), ("gh", FAKE_GH)):
            (self.fakebin / name).write_text(body)
            (self.fakebin / name).chmod(0o755)
        self.registry = tmp_path / "registry.json"
        self.temp = tmp_path / "runner-temp"  # RUNNER_TEMP, where the artifact download put the two digests
        (self.temp / "digests").mkdir(parents=True)
        for digest in OURS:
            (self.temp / "digests" / digest.removeprefix("sha256:")).touch()

    def env(self, **fake: str) -> dict:
        path = f"{self.fakebin}{os.pathsep}{os.environ['PATH']}"
        return {"PATH": path, "FAKE_REGISTRY": str(self.registry), "FAKE_OTHER": OTHER, **fake}

    def __call__(self, event, sha, *, head, held, gh_error=False, fail=(), move=None):
        """Runs the job for <event> on commit <sha>, while main's head is <head> and :main holds commit <held>'s
        index (OTHER). Returns the job's conclusion, one entry per step and the registry afterwards."""
        others = {"sha256:" + "c" * 64: "linux/amd64", "sha256:" + "d" * 64: "linux/arm64"}
        images = {d: {"platform": p, "revision": sha} for d, p in OURS.items()}
        images |= {d: {"platform": p, "revision": held} for d, p in others.items()}
        registry = {"images": images, "indexes": {OTHER: list(others)}, "tags": {MAIN: OTHER}, "created": []}
        self.registry.write_text(json.dumps(registry))
        fake = {"FAKE_HEAD": head, "FAKE_FAIL": " ".join(fail)}
        fake |= ({"FAKE_GH_ERROR": "1"} if gh_error else {}) | ({"FAKE_MOVE": move} if move else {})
        github = {"GITHUB_EVENT_NAME": event, "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": sha}
        base = self.env(**fake) | github | {"GITHUB_REPOSITORY": "o/r", "RUNNER_TEMP": str(self.temp), "IMAGE": IMAGE}
        ctx = {"event": event, "outputs": {}, "temp": str(self.temp)}
        log, failed = [], False
        for i, s in enumerate(steps("manifest")):
            assert set(s) <= STEP_KEYS, s  # e.g. continue-on-error or shell: teach the walk first
            name = s.get("name") or s["uses"].split("@")[0]
            if failed or ("if" in s and not condition(s["if"], ctx)):
                log.append({"name": name, "ran": False})
            elif "uses" in s:
                inputs = {k: render(v, ctx) for k, v in s.get("with", {}).items()}
                log.append({"name": name, "ran": True, "with": inputs})
            else:
                script, output = self.tmp / f"step-{i}.sh", self.tmp / f"output-{i}"
                script.write_text(s["run"])
                output.write_text("")
                env = base | {k: render(v, ctx) for k, v in s.get("env", {}).items()} | {"GITHUB_OUTPUT": str(output)}
                cwd = render(s.get("working-directory", self.workspace), ctx)
                proc = subprocess.run(["bash", "-e", str(script)], cwd=cwd, env=env, **(CAPTURE | {"check": False}))
                if "id" in s:
                    ctx["outputs"][s["id"]] = dict(line.split("=", 1) for line in output.read_text().splitlines())
                log.append({"name": name, "ran": True, "output": proc.stdout + proc.stderr})
                failed = proc.returncode != 0
        return ("failure" if failed else "success"), log, json.loads(self.registry.read_text())


@pytest.fixture
def manifest_job(tmp_path):
    return ManifestJob(tmp_path)


def entry(log, name):
    (e,) = [e for e in log if e["name"] == name]
    return e


def attested(log) -> str:
    """The index digest the three attestation steps were given, or '' when none of them ran."""
    provenance, sbom, sbom_attestation = (entry(log, name) for name in ATTESTATIONS)
    assert provenance["ran"] == sbom["ran"] == sbom_attestation["ran"]  # all three or none
    if not provenance["ran"]:
        return ""
    digest = provenance["with"]["subject-digest"]
    assert sbom["with"]["image"] == f"{IMAGE}@{digest}" and sbom_attestation["with"]["subject-digest"] == digest
    return digest


@BASH
def test_a_push_of_main_s_head_attests_its_sha_tag_then_moves_main(manifest_job):
    c1, c2, c3 = manifest_job.commits
    conclusion, log, reg = manifest_job("push", c3, head=c3, held=c2)
    assert conclusion == "success"
    sha_tag = f"{IMAGE}:sha-{c3[:7]}"
    assert reg["created"] == [[sha_tag], [MAIN]]  # :sha-<short> first, then :main
    assert reg["tags"][sha_tag] == reg["tags"][MAIN] == attested(log) == OURS_INDEX  # :main is the attested index
    ran = [e["name"] for e in log if e["ran"]]
    assert ran.index(ATTESTATIONS[-1]) < ran.index(PUSH_CHECK)  # attested before anything decides about :main
    assert SCHEDULED_CHECK not in ran


@BASH
def test_a_push_main_has_moved_past_gets_its_sha_tag_and_leaves_main(manifest_job):
    c1, c2, c3 = manifest_job.commits
    conclusion, log, reg = manifest_job("push", c2, head=c3, held=c3)  # c3's run moved :main first
    assert conclusion == "success"
    assert reg["created"] == [[f"{IMAGE}:sha-{c2[:7]}"]]
    assert reg["tags"][f"{IMAGE}:sha-{c2[:7]}"] == attested(log) == OURS_INDEX
    assert reg["tags"][MAIN] == OTHER  # untouched
    assert "a newer commit's run moved it" in entry(log, PUSH_CHECK)["output"]
    assert not entry(log, MOVE_MAIN)["ran"]


@BASH
@pytest.mark.parametrize("error", ["api", "registry"])
def test_a_push_whose_main_check_errs_still_gets_its_sha_tag(manifest_job, error):
    # c2 descends from c1, which :main holds, so :main would move to it. With an error reading main's head (API) or
    # :main (registry) nothing is safe to decide: the run stays green, its :sha-<short> written and attested, and :main
    # stays where it is, with a warning.
    c1, c2, c3 = manifest_job.commits
    registry_error = [MAIN] if error == "registry" else []
    conclusion, log, reg = manifest_job("push", c2, head=c3, held=c1, gh_error=error == "api", fail=registry_error)
    assert conclusion == "success"
    assert reg["created"] == [[f"{IMAGE}:sha-{c2[:7]}"]]
    assert reg["tags"][f"{IMAGE}:sha-{c2[:7]}"] == attested(log) == OURS_INDEX
    assert reg["tags"][MAIN] == OTHER
    assert "::warning::" in entry(log, PUSH_CHECK)["output"] and "::error::" not in entry(log, PUSH_CHECK)["output"]
    assert not entry(log, MOVE_MAIN)["ran"]


@BASH
def test_a_failed_main_write_on_a_push_leaves_main_and_the_run_green(manifest_job):
    c1, c2, c3 = manifest_job.commits
    conclusion, log, reg = manifest_job("push", c3, head=c3, held=c2, fail=[MAIN])  # main's head: :main is never read
    assert conclusion == "success"
    assert reg["tags"][f"{IMAGE}:sha-{c3[:7]}"] == attested(log) == OURS_INDEX
    assert reg["tags"][MAIN] == OTHER
    assert "::warning::could not write" in entry(log, MOVE_MAIN)["output"]


@BASH
@pytest.mark.parametrize("trouble", ["write", "read-back"])
def test_a_push_that_cannot_publish_its_sha_tag_fails_before_main(manifest_job, trouble):
    # a registry error writing :sha-<short>, or a :sha-<short> that does not list this run's images: the run fails
    # (re-run it) before anything is attested or :main is looked at
    c1, c2, c3 = manifest_job.commits
    sha_tag = f"{IMAGE}:sha-{c3[:7]}"
    if trouble == "write":
        conclusion, log, reg = manifest_job("push", c3, head=c3, held=c2, fail=[sha_tag])
    else:
        conclusion, log, reg = manifest_job("push", c3, head=c3, held=c2, move=sha_tag)
        assert f"::error::{sha_tag} ({OTHER}) does not list this run's images" in entry(log, CREATE)["output"]
    assert conclusion == "failure"
    assert attested(log) == "" and not entry(log, PUSH_CHECK)["ran"] and not entry(log, MOVE_MAIN)["ran"]
    assert reg["tags"][MAIN] == OTHER


@BASH
@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
def test_a_scheduled_or_manual_run_of_main_s_head_moves_main(manifest_job, event):
    c1, c2, c3 = manifest_job.commits
    conclusion, log, reg = manifest_job(event, c3, head=c3, held=c2)
    assert conclusion == "success"
    assert reg["created"] == [[MAIN]]  # never a :sha-<short>: only a push writes one
    assert reg["tags"][MAIN] == attested(log) == OURS_INDEX
    assert not entry(log, PUSH_CHECK)["ran"] and not entry(log, MOVE_MAIN)["ran"]


@BASH
@pytest.mark.parametrize("gh_error", [False, True])
def test_a_scheduled_run_that_does_not_move_main_publishes_nothing(manifest_job, gh_error):
    # c3's run moved :main past c2; or, with an API error, nothing is safe to decide (even from c1, an ancestor)
    c1, c2, c3 = manifest_job.commits
    conclusion, log, reg = manifest_job("schedule", c2, head=c3, held=c1 if gh_error else c3, gh_error=gh_error)
    assert conclusion == "success"
    assert reg["created"] == [] and reg["tags"][MAIN] == OTHER and attested(log) == ""
    assert "publishes nothing" in entry(log, CREATE)["output"]
    assert ("::warning::" in entry(log, SCHEDULED_CHECK)["output"]) == gh_error


@BASH
def test_a_scheduled_run_whose_main_is_taken_over_attests_nothing(manifest_job):
    c1, c2, c3 = manifest_job.commits
    conclusion, log, reg = manifest_job("schedule", c3, head=c3, held=c2, move=MAIN)  # a newer run writes :main at once
    assert conclusion == "success"
    assert reg["created"] == [[MAIN]] and reg["tags"][MAIN] == OTHER and attested(log) == ""
    assert "::notice::a newer run moved :main on" in entry(log, CREATE)["output"]


@BASH
def test_a_scheduled_run_that_cannot_write_main_fails(manifest_job):
    # unlike after a push, :main is all a scheduled run publishes, and no release depends on it (main-runs-green.sh
    # counts push runs only): a registry error writing :main fails the run, and nothing is attested
    c1, c2, c3 = manifest_job.commits
    conclusion, log, reg = manifest_job("schedule", c3, head=c3, held=c2, fail=[MAIN])  # main's head: :main not read
    assert conclusion == "failure"
    assert reg["created"] == [] and reg["tags"][MAIN] == OTHER and attested(log) == ""
    assert entry(log, SCHEDULED_CHECK)["ran"] and not entry(log, PUSH_CHECK)["ran"]


@BASH
def test_the_release_finds_the_sha_tag_a_push_wrote(manifest_job, tmp_path):
    c1, c2, c3 = manifest_job.commits
    conclusion, _, _ = manifest_job("push", c2, head=c3, held=c3)  # even a push whose commit :main moved past
    assert conclusion == "success"
    digests = tmp_path / "release-digests"
    digests.mkdir()
    release_source = ROOT / ".github" / "ci" / "release-source.sh"
    proc = subprocess.run([str(release_source), IMAGE, c2, str(digests)], env=manifest_job.env(), **CAPTURE)
    assert sorted(p.name for p in digests.iterdir()) == sorted(d.removeprefix("sha256:") for d in OURS)
    assert proc.stdout == f"amd64={IMAGE}@{next(iter(OURS))}\n"  # the amd64 image, for the release-time scan


def test_the_release_promotes_main_s_image_and_never_builds():
    release = steps("release")
    assert not [s for s in release if "build-push-action" in s.get("uses", "")]
    names = [s.get("name") for s in release]
    order = [
        "A release tag is strict, equals pyproject.toml's version and is on main",
        "Main's ci and image runs passed for this commit",
        "The image main tested",
        "Scan for fixable critical vulnerabilities",
        "Counted releases, and whether this one moves :latest and :X.Y",
        "Refuse to overwrite an existing release",
        "Create the release index",
    ]
    assert [n for n in names if n in order] == order
    assert release[0]["with"]["fetch-depth"] == 0
    assert ".github/ci/release-source.sh" in step("release", "The image main tested")["run"]
    assert WORKFLOW["jobs"]["release"]["permissions"]["actions"] == "read"


def test_latest_and_minor_follow_the_release_check():
    create = step("release", "Create the release index")
    assert create["env"]["LATEST"] == "${{ steps.release.outputs.latest }}"
    assert create["env"]["MINOR"] == "${{ steps.release.outputs.minor }}"
    assert 'args=(-t "$IMAGE:$VERSION")' in create["run"]  # the version tag is always among the tags written
    counted = step("release", "Counted releases, and whether this one moves :latest and :X.Y")
    assert "counted-releases.sh" in counted["run"]
    scan = step("release", "Scan for fixable critical vulnerabilities")["with"]
    image_scan = step("image", "Scan for fixable critical vulnerabilities")
    assert scan == image_scan["with"] | {"image": "${{ steps.source.outputs.amd64 }}"}  # the same gate as main's
    assert step("release", "Scan for fixable critical vulnerabilities")["uses"] == image_scan["uses"]
