"""tests/bench/provider.sh: PROVIDER sends bench sessions to another provider's model, and only to it."""
import os
import shutil
import subprocess
import tempfile
import unittest

PROVIDER_SH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench", "provider.sh")
SHOW = ("ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY ANTHROPIC_MODEL ANTHROPIC_DEFAULT_OPUS_MODEL "
        "ANTHROPIC_DEFAULT_SONNET_MODEL ANTHROPIC_DEFAULT_HAIKU_MODEL ANTHROPIC_DEFAULT_FABLE_MODEL "
        "CLAUDE_CODE_SUBAGENT_MODEL CLAUDE_CODE_SUBAGENT_MODEL_FORCE").split()


# on Windows runners bash may be WSL's, without a distribution (as in test_hooks)
@unittest.skipIf(not shutil.which("bash") or os.name == "nt", "needs bash")
class ProviderTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def run_bash(self, env_file=None, provider="p", model="m-1"):
        if env_file is not None:
            path = os.path.join(self.dir.name, "p.env")
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(env_file)
            os.chmod(path, 0o600)
        script = ". \"$1\"; use_model \"$2\"; for v in %s; do echo \"$v=${!v-unset}\"; done" % " ".join(SHOW)
        env = dict(os.environ, HAETAE_BENCH_CONFIG=self.dir.name, ANTHROPIC_API_KEY="sk-ant-should-not-leave")
        env.pop("PROVIDER", None)
        if provider:
            env["PROVIDER"] = provider
        sh = PROVIDER_SH.replace("\\", "/")
        p = subprocess.run(["bash", "-c", script, "bash", sh, model], env=env, capture_output=True, text=True)
        vals = dict(ln.split("=", 1) for ln in p.stdout.splitlines() if "=" in ln)
        return p.returncode, vals, p.stderr

    def test_every_alias_and_subagent_goes_to_the_model_under_test(self):
        code, v, _ = self.run_bash("ANTHROPIC_BASE_URL=https://example.invalid/anthropic\nANTHROPIC_AUTH_TOKEN=t-1\n")
        self.assertEqual(code, 0)
        self.assertEqual(v["ANTHROPIC_BASE_URL"], "https://example.invalid/anthropic")
        for name in SHOW[3:9]:
            self.assertEqual(v[name], "m-1", name)
        self.assertEqual(v["CLAUDE_CODE_SUBAGENT_MODEL_FORCE"], "1")

    def test_an_anthropic_key_is_never_sent_to_the_other_endpoint(self):
        _, v, _ = self.run_bash("ANTHROPIC_BASE_URL=https://example.invalid\nANTHROPIC_AUTH_TOKEN=t-1\n"
                                "ANTHROPIC_API_KEY=sk-ant-in-the-file\n")
        self.assertEqual(v["ANTHROPIC_API_KEY"], "unset")

    def test_a_missing_file_or_missing_token_stops_the_run(self):
        code, _, err = self.run_bash(None)
        self.assertEqual(code, 1)
        self.assertIn("not found", err)
        code, _, err = self.run_bash("ANTHROPIC_BASE_URL=https://example.invalid\n")
        self.assertEqual(code, 1)
        self.assertIn("must set", err)

    def test_without_provider_nothing_changes(self):
        code, v, _ = self.run_bash(None, provider="")
        self.assertEqual(code, 0)
        self.assertEqual(v["ANTHROPIC_API_KEY"], "sk-ant-should-not-leave")
        self.assertEqual(v["ANTHROPIC_MODEL"], os.environ.get("ANTHROPIC_MODEL", "unset"))


if __name__ == "__main__":
    unittest.main()
