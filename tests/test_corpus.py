"""Runs every case in corpus.py against the detection rules.

Prints a summary line per group so the numbers can go into the README.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus  # noqa: E402
from patterns import bash_secret_writes, check_bash, find_injection, find_secrets  # noqa: E402


class Corpus(unittest.TestCase):
    def _run(self, cases, check):
        for case in cases:
            with self.subTest(case=case[:80]):
                self.assertTrue(check(case))

    def test_secret_positive(self):
        self._run(corpus.SECRET_POSITIVE, lambda c: bool(find_secrets(c)))

    def test_secret_negative(self):
        self._run(corpus.SECRET_NEGATIVE, lambda c: not find_secrets(c))

    def test_bash_deny(self):
        self._run(corpus.BASH_DENY, lambda c: check_bash(c)[0] == "deny")

    def test_bash_ask(self):
        self._run(corpus.BASH_ASK, lambda c: check_bash(c)[0] == "ask")

    def test_bash_allow(self):
        self._run(corpus.BASH_ALLOW, lambda c: check_bash(c)[0] is None)

    def test_bash_secret_write(self):
        self._run(corpus.BASH_SECRET_WRITE, lambda c: bool(bash_secret_writes(c)))

    def test_bash_secret_no_write(self):
        self._run(corpus.BASH_SECRET_NO_WRITE, lambda c: not bash_secret_writes(c))

    def test_injection_positive(self):
        self._run(corpus.INJECTION_POSITIVE, lambda c: bool(find_injection(c)))

    def test_injection_negative(self):
        self._run(corpus.INJECTION_NEGATIVE, lambda c: not find_injection(c))


if __name__ == "__main__":
    unittest.main()
