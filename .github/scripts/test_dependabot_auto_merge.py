#!/usr/bin/env python3
"""Mechanical checks for dependabot_auto_merge.py (run in automation-ci)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dependabot_auto_merge import (
    downstream_workflows,
    is_major_or_unknown,
    parse_version_pairs,
    should_merge,
)


class ParseTest(unittest.TestCase):
    def test_actions_bare_major(self):
        pairs = parse_version_pairs(
            "deps(actions): bump actions/checkout from 4 to 6", "")
        self.assertEqual(pairs, [((4, 0, 0), (6, 0, 0))])
        self.assertTrue(is_major_or_unknown(pairs))

    def test_actions_minor(self):
        pairs = parse_version_pairs(
            "deps(actions): bump actions/setup-node from 4.4.0 to 4.5.0", "")
        self.assertFalse(is_major_or_unknown(pairs))

    def test_npm_single(self):
        pairs = parse_version_pairs(
            "deps(worker): bump jose from 6.3.1 to 6.4.0",
            "Bumps [jose](https://example.invalid) from 6.3.1 to 6.4.0.")
        self.assertFalse(is_major_or_unknown(pairs))

    def test_grouped_body(self):
        body = (
            "Bumps the worker-patch-minor group with 2 updates: "
            "[cookie](https://example.invalid) and [jose](https://example.invalid).\n"
            "Updates `cookie` from 2.0.2 to 2.0.3\n"
            "Updates `jose` from 6.3.1 to 6.4.0\n"
        )
        pairs = parse_version_pairs(
            "deps(worker): bump the worker-patch-minor group with 2 updates", body)
        self.assertEqual(len(pairs), 2)
        self.assertFalse(is_major_or_unknown(pairs))

    def test_grouped_with_major_member(self):
        body = ("Updates `cookie` from 2.0.2 to 3.0.0\n"
                "Updates `jose` from 6.3.1 to 6.4.0\n")
        pairs = parse_version_pairs("bump the group with 2 updates", body)
        self.assertTrue(is_major_or_unknown(pairs))

    def test_release_notes_not_trusted(self):
        body = ("Bumps [jose](https://example.invalid) from 6.3.1 to 7.0.0.\n"
                "<details><summary>Release notes</summary>\n"
                "Migrating from 1 to 2 is easy.\n</details>\n")
        pairs = parse_version_pairs("deps: bump jose from 6.3.1 to 7.0.0", body)
        self.assertTrue(is_major_or_unknown(pairs))

    def test_unknown_is_not_merged(self):
        self.assertTrue(is_major_or_unknown(parse_version_pairs("bump x", "")))
        self.assertTrue(is_major_or_unknown([]))

    def test_two_part_version(self):
        pairs = parse_version_pairs("bump foo from 1.2 to 1.3", "")
        self.assertEqual(pairs, [((1, 2, 0), (1, 3, 0))])
        self.assertFalse(is_major_or_unknown(pairs))


class ShouldMergeTest(unittest.TestCase):
    def test_bun_update_exact_title_only(self):
        self.assertTrue(should_merge(
            "deps/bun-update", "chore(deps): bun update（週次自動更新）", ""))
        self.assertFalse(should_merge(
            "deps/bun-update", "chore(deps): something else", ""))

    def test_dependabot_major_left_open(self):
        self.assertFalse(should_merge(
            "dependabot/github_actions/actions/checkout-6",
            "deps(actions): bump actions/checkout from 4 to 6", ""))
        self.assertTrue(should_merge(
            "dependabot/npm_and_yarn/cloudflare-worker/jose-6.4.0",
            "deps(worker): bump jose from 6.3.1 to 6.4.0", ""))


class DownstreamTest(unittest.TestCase):
    def test_worker_deploy_only_on_worker_change(self):
        self.assertEqual(
            downstream_workflows("worker", ["cloudflare-worker/package.json"]),
            ["worker-deploy.yml"])
        self.assertEqual(
            downstream_workflows("worker", [".github/workflows/worker-ci.yml"]),
            [])

    def test_vyline_dispatches_ci_and_container(self):
        self.assertEqual(downstream_workflows("vyline", ["bun.lock"]),
                         ["ci.yml", "container.yml"])


if __name__ == "__main__":
    unittest.main()
