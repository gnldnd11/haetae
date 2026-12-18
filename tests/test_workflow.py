# Cases in RISKY, SAFE and LONG are taken from tests/test_workflow_reminder.py of the
# security-guidance plugin (anthropics/claude-plugins-official), Copyright 2026 Anthropic, PBC,
# under the Apache License 2.0 (hooks/lib/LICENSE-APACHE-2.0). The rest is haetae's.
"""Tests for hooks/lib/workflow.py (GitHub Actions injection) and how scan, the hook and audit-config use it."""
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks", "lib"))
import workflow  # noqa: E402

OLD = "on: push\njobs:\n  a:\n    steps:\n      - run: echo hi\n"
ON_TARGET = "on: pull_request_target\njobs:\n  a:\n    steps:\n"

RISKY = [
    'run: echo "${{ github.event.issue.title }}"',
    "- run: |\n    make\n    echo ${{ github.head_ref }}\n",
    "- run: |\r\n    echo ${{ github.head_ref }}\r\n",
    "- run: echo\n    ${{ github.event.comment.body }}",
    "- { name: x, run: 'echo ${{ github.head_ref }}' }",
    "with:\n  script: |\n    f(`${{ github.event.review.body }}`)",
    "run: echo ${{ github.event.commits[0].message }}",
    "run: echo ${{ join(github.event.commits.*.message, ',') }}",
    "run: echo ${{ github.event['issue']['title'] }}",
    "run: echo '${{ toJSON(github.event) }}'",
    "run: deploy ${{ github.event.client_payload.version }}",
    "env:\n  TITLE: ${{ github.event.issue.title }}\nrun: echo ${{ env.TITLE }}",
    "ref: refs/pull/${{ github.event.client_payload.pr_number }}/head",
    ON_TARGET + "      - with:\n          ref: ${{ github.event.pull_request.head.sha }}",
    ON_TARGET + "      - with:\n          ref: ${{ steps.pr.outputs.sha }}",
    ON_TARGET + "      - run: gh pr checkout $PR",
    ON_TARGET + "      - run: echo ${{ steps.title.outputs.title }}",
    "on:\n- pull_request_target\njobs:\n  a:\n    steps:\n    - with:\n        ref: ${{ github.event.pull_request.head.sha }}",
    "run: echo '${{ toJSON(github.event.issue) }}'",
    "run: echo ${{ github . event . issue . title }}",
    "run: |\n  echo ${{\n    github.event.issue.title\n  }}",
    "- run: echo\n    title: ${{ github.event.issue.title }}",
    '- run: "echo\n    title: ${{ github.event.issue.title }}"',
    "shell: ${{ github.event.comment.body }}",
    ON_TARGET + "      - run: curl $URL | git apply",
    ON_TARGET + "      - run: git checkout ${{ github.event.pull_request.head.sha }}",
    ON_TARGET + "      - run: git clone ${{ github.event.pull_request.head.repo.clone_url }}",
    "\ufeffon: pull_request_target\nrun: gh pr checkout 1",
    ON_TARGET + "      - with: { ref: '${{ github.event.pull_request.head.sha }}' }",
    ON_TARGET + "      - {uses: actions/checkout@v4, with: {ref: '${{ github.head_ref }}'}}",
    "with: { script: \"f('${{ github.event.issue.title }}')\" }",
    "jobs: {a: {steps: [{run: 'echo ${{ github.event.issue.title }}'}]}}",
    "steps: [\n    {run: 'echo ${{ github.event.issue.title }}'}]",
    "env: {T: '${{ github.event.issue.title }}'}\nrun: echo ${{ env.T }}",
    "env:\n  COMMAND: ${{ github.event.comment.body }}\nrun: ${{ env.COMMAND }}",
    "on: [push, issue_comment]\nref: ${{ github.event.issue.number }}",
    "env:\n  T: >-\n    ${{ github.event.issue.title }}\n    b\nrun: echo ${{ env.T }}",
    "env:\n  T: >-\n    a\nrun: echo ${{ github.head_ref }}",
]

SAFE = [
    OLD,
    "run: echo ${{ matrix.os }} ${{ github.sha }} ${{ github.event.pull_request.number }}",
    "run: echo ${{ github.event.inputs.version }}",
    "- env:\n    TITLE: ${{ github.event.issue.title }}\n  run: echo \"$TITLE\"",
    '- run: |\n    echo "$TITLE"\n  env:\n    TITLE: ${{ github.event.issue.title }}',
    "concurrency:\n  group: ${{ github.workflow }}-${{ github.head_ref || github.run_id }}",
    "if: ${{ github.head_ref != 'main' }}",
    "env:\n  COMMAND: ${{ github.event.comment.body }}\n  RUN: ${{ github.head_ref }}\nrun: ./bot \"$COMMAND\"",
    "env: {T: '${{ github.event.issue.title }}'}\nrun: echo \"$T\"",
    "on: pull_request\nwith: { ref: '${{ github.event.pull_request.head.sha }}' }",
    "if: true &&\n  ${{ github.head_ref != 'main' }}",
    "- run: make\n  env:\n    TITLE: ${{ github.event.issue.title }}",
    "- env:\n    T: >-\n      ${{ github.event.issue.title }}\n      b\n  run: echo \"$T\"",
    "- run: echo \"$T\"\n  env:\n    T: a\n      ${{ github.event.issue.title }}\n    U: |\n      ${{ github.head_ref }}",
    "env: # names\n  TITLE: ${{ github.event.issue.title }}",
    "with:\n  body: |\n    Thanks for ${{ github.event.issue.title }}",
    "# ${{ github.head_ref }}",
    "on: pull_request\nref: ${{ github.event.pull_request.head.sha }}",
    "on: push\nrun: echo ${{ steps.version.outputs.version }}",
    "on: push\nname: not pull_request_target\nrun: git fetch origin pull/1/head",
]

LONG = [
    "${{ " * 20000, "run: ${{ github.event.commits" + "." * 900 + "}}\n", "- " * 50000 + "${{",
    " " * 100000 + "on: ${{", "run: |\n" + "  x: ${{ github.event." * 5000, "git " * 50000]


class Detector(unittest.TestCase):
    def test_outside_text_or_code_put_to_use(self):
        for text in RISKY:
            with self.subTest(text=text[:80]):
                self.assertTrue(workflow.risky_workflow(text))
                self.assertTrue(workflow.risky_lines(text))

    def test_other_workflows_pass(self):
        for text in SAFE:
            with self.subTest(text=text[:80]):
                self.assertFalse(workflow.risky_workflow(text))
                self.assertEqual(workflow.risky_lines(text), [])

    def test_long_text_is_checked_quickly(self):
        for text in LONG:
            start = time.monotonic()
            workflow.risky_lines(text)
            self.assertLess(time.monotonic() - start, 5)

    def test_line_numbers(self):
        text = ("on: issues\njobs:\n  a:\n    steps:\n      - run: echo hi\n\n"
                "      - run: |\n          make\n          echo ${{ github.event.issue.title }}\n"
                "      - env:\n          T: ${{ github.event.issue.body }}\n        run: echo \"$T\"\n")
        self.assertEqual(workflow.risky_lines(text), [9])

    def test_line_numbers_after_an_expression_over_several_lines(self):
        text = ("on: issues\njobs:\n  a:\n    if: ${{\n      github.event_name == 'issues'\n      }}\n"
                "    steps:\n      - run: make\n      - run: echo ${{ github.event.issue.title }}\n")
        self.assertEqual(workflow.risky_lines(text), [9])

    def test_sure_and_unsure(self):
        text = ON_TARGET + ("      - run: gh pr checkout $PR\n"
                            "      - run: echo ${{ steps.title.outputs.title }}\n"
                            "      - run: echo \"${{ github.event.pull_request.title }}\"\n")
        self.assertEqual(workflow.risky_findings(text), [(5, True), (6, False), (7, True)])

    def test_paths(self):
        for p in (".github/workflows/ci.yml", "a/.github/workflows/x.yaml", "C:\\r\\.github\\workflows\\ci.yml"):
            self.assertTrue(workflow.is_workflow(p), p)
        for p in (".github/dependabot.yml", "workflows/ci.yml", ".github/workflows/README.md"):
            self.assertFalse(workflow.is_workflow(p), p)


if __name__ == "__main__":
    unittest.main()
