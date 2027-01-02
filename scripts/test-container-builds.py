#!/usr/bin/env python3
"""A pull request must build and test what a push publishes.

kanidm-image-swap.yml builds the images of every event but a release tag, and tests them. The
docker_build_*.yml workflows build them for release tags, and the `kubidm` name also for a push to
master. Both use reusable_container_build.yml. This checks that their inputs match, so that one
list can't change without the other, and that every event has each image and each check once. No
YAML library: the job blocks are read by their indentation.
"""
import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
REUSABLE = "uses: ./.github/workflows/reusable_container_build.yml"
# Published names that are not built under their own name on pull requests.
SAME_BUILD = {"kubidm": "kubidm-tools"}
GATE = re.compile(r"^    name: (Build \S+ Docker image)$", re.MULTILINE)


def calls(text):
    """The `with:` inputs of every call of the reusable build, by container name."""
    found = {}
    for block in text.split(REUSABLE)[1:]:
        lines = block.split("\n")[1:]
        assert lines[0] == "    with:", f"expected `with:` after the call, got {lines[0]!r}"
        inputs, key = {}, None
        for line in lines[1:]:
            entry = re.fullmatch(r"      (\w+): (.*)", line)
            if entry:
                key, value = entry.groups()
                inputs[key] = [] if value == "|" else value
            elif line.startswith("        ") and isinstance(inputs.get(key), list):
                inputs[key].append(line.strip())
            else:
                break
        found[inputs["container_name"]] = inputs
    return found


def build(inputs):
    """What decides the content of an image."""
    # An empty KUBIDM_FEATURES is the same as none: the Dockerfiles pass `--features=""`.
    args = sorted(a for a in inputs.get("build_args", []) if a != "KUBIDM_FEATURES=")
    return inputs["docker_file"], inputs.get("smoke_command"), args


def conditions(text):
    """The `if:` of every job, by job id. A folded value is joined into one line."""
    found = {}
    parts = re.split(r"^  ([\w-]+):\n", text.split("\njobs:\n", 1)[1], flags=re.MULTILINE)
    for job, block in zip(parts[1::2], parts[2::2]):
        entry = re.search(r"^    if: (>-\n(?:      .*\n)+|.*)", block, re.MULTILINE)
        if entry:
            value = entry.group(1).removeprefix(">-")
            found[job] = " ".join(line.strip() for line in value.split("\n")).strip()
    return found


def push_refs(text):
    """The refs whose push starts a workflow: of `branches` and of `tags`."""
    block = re.search(r"^  push:\n((?:    .*\n)*)", text, re.MULTILINE)
    found = {"branches": [], "tags": []}
    key = None
    for line in (block.group(1) if block else "").splitlines():
        entry = re.fullmatch(r"    (\w+):(?: \[(.*)\])?", line)
        if entry:
            key = entry.group(1)
            found[key] = [ref.strip(' "') for ref in (entry.group(2) or "").split(",") if ref]
        else:
            found[key].append(line.strip().removeprefix("- ").strip('"'))
    return found


def publish_workflows():
    return {path.name: path.read_text() for path in sorted(WORKFLOWS.glob("docker_build_*.yml"))}


class ContainerBuildsTest(unittest.TestCase):
    def setUp(self):
        self.tests = (WORKFLOWS / "kanidm-image-swap.yml").read_text()
        self.published = {}
        for text in publish_workflows().values():
            self.published.update(calls(text))
        self.tested = calls(self.tests)

    def test_every_published_image_is_built_the_same_on_a_pull_request(self):
        self.assertEqual({"kubidmd", "kubidm", "kubidm-tools", "radius"}, set(self.published))
        for name, inputs in self.published.items():
            with self.subTest(image=name):
                self.assertEqual(build(inputs), build(self.tested[SAME_BUILD.get(name, name)]))
        self.assertEqual({SAME_BUILD.get(n, n) for n in self.published}, set(self.tested))

    def test_the_tests_run_on_the_published_builds(self):
        # A second build here would test something else than what is published.
        self.assertNotIn("docker/build-push-action", self.tests)
        self.assertEqual(
            {"server", "tools", "radius"}, {i.get("swap_image") for i in self.tested.values()}
        )

    def test_pull_requests_report_every_image_gate(self):
        published = [name for text in publish_workflows().values() for name in GATE.findall(text)]
        self.assertEqual(4, len(published))
        self.assertEqual(sorted(published), sorted(GATE.findall(self.tests)))

    def test_a_push_publishes_every_image_and_reports_every_gate_once(self):
        self.assertEqual({"branches": ["master"], "tags": []}, push_refs(self.tests))
        found = conditions(self.tests)
        gates = [
            name
            for job, name in re.findall(
                r"^  (\w+):\n    name: (Build \S+ Docker image)$", self.tests, re.MULTILINE
            )
            if "github.event_name != 'push'" not in found[job]
        ]
        self.assertEqual(3, len(gates))
        master = {"images": list(self.tested), "gates": gates}
        tag = {"images": [], "gates": []}
        for name, text in publish_workflows().items():
            refs = push_refs(text)
            with self.subTest(workflow=name):
                self.assertEqual(["v*.*.*"], refs["tags"])
                self.assertIn(refs["branches"], ([], ["master"]))
            for event in [tag, master] if refs["branches"] else [tag]:
                event["images"] += calls(text)
                event["gates"] += GATE.findall(text)
        for event in (master, tag):
            self.assertEqual(sorted(self.published), sorted(event["images"]))
            self.assertEqual(sorted(GATE.findall(self.tests)), sorted(event["gates"]))

    def test_no_image_job_or_gate_is_skipped(self):
        # A skipped required check counts as passed: a manual run of a pull request's branch or
        # a merge queue must not skip one. Only the gate of the `kubidm` image may skip a push,
        # docker_build_kubidm.yml reports it there.
        found = conditions(self.tests)
        for job in ["kubidmd_build", "kubidm_tools_build", "radius_build"]:
            with self.subTest(job=job):
                self.assertEqual("always()", found[job])
        self.assertEqual("always() && github.event_name != 'push'", found["kubidm_build"])
        for job in self.tested:
            with self.subTest(job=job):
                self.assertEqual(
                    "${{ !cancelled() && needs.changes.outputs.docs_only != 'true' }}", found[job]
                )
        for name, text in publish_workflows().items():
            gates = [job for job in conditions(text) if job.endswith("_build")]
            with self.subTest(workflow=name):
                self.assertEqual(["always()"], [conditions(text)[job] for job in gates])

    def test_only_a_push_publishes(self):
        reusable = (WORKFLOWS / "reusable_container_build.yml").read_text()
        self.assertIn(
            "&& github.event_name == 'push' && (github.ref ==",
            conditions(reusable)["container_push"],
        )

    def test_a_manual_run_replaces_no_push(self):
        # In one group, a newer run cancels the one that waits.
        self.assertIn(
            "\nconcurrency:\n  group: ${{ github.workflow }}-${{ github.ref }}"
            "${{ github.event_name == 'workflow_dispatch' && '-manual' || '' }}\n",
            self.tests,
        )

    def test_an_older_run_of_master_does_not_publish_again(self):
        reusable = (WORKFLOWS / "reusable_container_build.yml").read_text()
        push = reusable.split("\n  container_push:\n", 1)[1]
        self.assertIn(
            "        id: newer\n"
            "        if: github.ref == 'refs/heads/master' && github.run_attempt > 1\n",
            push,
        )
        for step in ["Download artifact", "Push, sign and attest image"]:
            with self.subTest(step=step):
                self.assertIn(
                    f"      - name: {step}\n"
                    "        if: steps.newer.outputs.found != 'true'\n",
                    push,
                )

    def test_a_different_build_is_seen(self):
        call = f"    {REUSABLE}\n    with:\n      container_name: a\n      docker_file: b\n"
        plain = build(calls(call)["a"])
        empty = call + "      build_args: |\n        KUBIDM_FEATURES=\n"
        self.assertEqual(plain, build(calls(empty)["a"]))
        self.assertNotEqual(plain, build(calls(empty.replace("RES=", "RES=x"))["a"]))


if __name__ == "__main__":
    unittest.main()
