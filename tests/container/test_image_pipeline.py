"""Static checks on container/Dockerfile and .github/workflows/image.yml for rules nothing else can test locally.

The image is built and published only in CI (amd64 is never built on this Mac), so these pin the review fixes:
the label build-args never rebuild layers, a tag never builds (a release only promotes main's tested image), no
main run is cancelled for another, and :main moves only forward. The manifest job's Create step also runs whole,
against a fake ``docker``.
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


def test_main_moves_only_forward():
    manifest = steps("manifest")
    checkout = manifest[0]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 0}  # main's history, for the ancestry
    names = [s.get("name") for s in manifest]
    forward = "Does this commit move :main forward"
    assert names[names.index(forward) :][:3] == [forward, "Tags", "Create the multi-arch manifest"]  # right before
    assert step("manifest", forward)["id"] == "forward"
    assert '.github/ci/main-moves-forward.sh "$IMAGE" "$GITHUB_SHA"' in step("manifest", forward)["run"]
    tags = step("manifest", "Tags")["with"]["tags"].splitlines()
    assert "type=raw,value=main,enable=${{ steps.forward.outputs.main == 'true' }}" in tags
    assert "type=sha,prefix=sha-,enable=${{ github.event_name == 'push' }}" in tags  # every push, whatever :main does
    assert step("manifest", "Tags")["if"] == "github.event_name == 'push' || steps.forward.outputs.main == 'true'"


def test_the_manifest_job_attests_only_its_own_index():
    create = step("manifest", "Create the multi-arch manifest")["run"]
    assert "head -n1" not in create  # the first tag was :main, which a newer run may have moved since
    assert "ref=$IMAGE:main\n" in create and '[ "$t" = "$IMAGE:main" ] || ref=$t' in create  # :sha-<short> first
    assert 'if [ "$GITHUB_EVENT_NAME" = push ]; then echo "::error::no tags' in create  # a push always tags
    for name in ("Attest build provenance", "SBOM (SPDX)", "Attest the SBOM"):
        assert step("manifest", name)["if"] == "steps.create.outputs.digest != ''"


# The Create step's script runs the way GitHub runs a `run:` with no `shell:` (`bash -e <file>`), against a fake
# ``docker buildx imagetools`` whose registry is a JSON file: ``create`` points each -t tag at an index of the
# sources, ``inspect`` reads a tag or digest back. FAKE_MOVE names a tag that "a newer run" points at OTHER right
# after this run's create.
IMAGE = "ghcr.io/git-cgallagher/code-orca-runtime"
MAIN, SHA = f"{IMAGE}:main", f"{IMAGE}:sha-1234567"
OTHER = "sha256:" + "f" * 64  # another commit's index, which :main holds before the step runs
OURS = ["sha256:" + c * 64 for c in "ab"]  # this run's two platform digests (the downloaded artifact's file names)
FAKE_DOCKER = (
    f"#!{sys.executable}\n"
    + """
import hashlib, json, os, sys
assert sys.argv[1:3] == ["buildx", "imagetools"], sys.argv
path = os.environ["FAKE_REGISTRY"]
reg = json.load(open(path))
cmd, args = sys.argv[3], sys.argv[4:]
if cmd == "create":
    tags = [args[i + 1] for i, a in enumerate(args) if a == "-t"]
    sources = [a for i, a in enumerate(args) if a != "-t" and (i == 0 or args[i - 1] != "-t")]
    manifests = sorted(s.split("@", 1)[1] for s in sources)
    digest = "sha256:" + hashlib.sha256(" ".join(manifests).encode()).hexdigest()
    reg["indexes"][digest] = manifests
    reg["tags"].update({t: digest for t in tags})
    if os.environ.get("FAKE_MOVE"):
        reg["tags"][os.environ["FAKE_MOVE"]] = os.environ["FAKE_OTHER"]
    reg["created"].append(tags)
    json.dump(reg, open(path, "w"))
    sys.exit(0)
assert cmd == "inspect", sys.argv
raw = "--raw" in args
args = [a for a in args if a != "--raw"]
fmt = args[args.index("--format") + 1] if "--format" in args else None
digest = args[0].split("@", 1)[1] if "@" in args[0] else reg["tags"][args[0]]
if fmt == "{{json .Manifest.Digest}}":
    print(json.dumps(digest))
elif raw:
    print(json.dumps({"manifests": [{"digest": d} for d in reg["indexes"][digest]]}))
else:
    assert fmt is None, sys.argv
    print("Name: " + args[0])
"""
)


def run_create(tmp_path, event, tags, move=None):
    fakebin, digests = tmp_path / "fakebin", tmp_path / "digests"
    fakebin.mkdir()
    digests.mkdir()
    (fakebin / "docker").write_text(FAKE_DOCKER)
    (fakebin / "docker").chmod(0o755)
    for d in OURS:
        (digests / d.removeprefix("sha256:")).touch()
    registry, script, out = tmp_path / "registry.json", tmp_path / "create.sh", tmp_path / "output"
    registry.write_text(
        json.dumps({"tags": {MAIN: OTHER}, "indexes": {OTHER: ["sha256:1", "sha256:2"]}, "created": []})
    )
    script.write_text(step("manifest", "Create the multi-arch manifest")["run"])
    out.touch()
    env = {
        "PATH": f"{fakebin}{os.pathsep}{os.environ['PATH']}",
        "IMAGE": IMAGE,
        "TAGS": "".join(t + "\n" for t in tags),  # one per line, as docker/metadata-action writes them
        "GITHUB_EVENT_NAME": event,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_SHA": "1234567" + "0" * 33,
        "GITHUB_OUTPUT": str(out),
        "FAKE_REGISTRY": str(registry),
        "FAKE_OTHER": OTHER,
        **({"FAKE_MOVE": move} if move else {}),
    }
    proc = subprocess.run(["bash", "-e", str(script)], cwd=digests, env=env, capture_output=True, text=True)
    return proc, json.loads(registry.read_text()), out.read_text()


OURS_INDEX = "sha256:" + hashlib.sha256(" ".join(OURS).encode()).hexdigest()


@pytest.mark.skipif(sys.platform == "win32", reason="bash; not run on Windows")
@pytest.mark.parametrize(
    ("event", "tags", "move", "main_after", "digest"),
    [
        ("push", [MAIN, SHA], None, OURS_INDEX, OURS_INDEX),  # main's head: :main and :sha-<short>
        ("push", [SHA], None, OTHER, OURS_INDEX),  # :main stays; the commit still gets :sha-<short>
        ("push", [MAIN, SHA], MAIN, OTHER, OURS_INDEX),  # :main taken over at once: :sha-<short> is still ours
        ("schedule", [MAIN], None, OURS_INDEX, OURS_INDEX),  # the weekly rebuild of main's head
        ("schedule", [MAIN], MAIN, OTHER, ""),  # :main taken over before the read-back: nothing to attest
        ("schedule", [], None, OTHER, ""),  # a commit :main moved past: publishes nothing, ends green
    ],
)
def test_the_create_step_tags_and_attests_only_this_run_s_index(tmp_path, event, tags, move, main_after, digest):
    proc, reg, out = run_create(tmp_path, event, tags, move)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert reg["created"] == ([tags] if tags else [])
    assert reg["tags"][MAIN] == main_after
    if SHA in tags:
        assert reg["tags"][SHA] == OURS_INDEX
    assert out == (f"digest={digest}\n" if digest else "")  # the attestation steps run only on a digest
    if not digest:
        assert "::notice::" in proc.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="bash; not run on Windows")
@pytest.mark.parametrize(
    ("tags", "move", "error"),
    [
        ([], None, "::error::no tags for refs/heads/main"),  # a push always gets :sha-<short>
        ([SHA], SHA, f"::error::{SHA} ({OTHER}) does not list this run's images"),
    ],
)
def test_the_create_step_fails_a_push_it_cannot_tag(tmp_path, tags, move, error):
    proc, _, out = run_create(tmp_path, "push", tags, move)
    assert proc.returncode == 1 and error in proc.stdout
    assert out == ""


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
