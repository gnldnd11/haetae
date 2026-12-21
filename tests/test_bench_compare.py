"""compare.py must read the command of every ArmorCode case, including the ones a test loops over."""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("compare", os.path.join(HERE, "bench", "compare.py"))
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)

SOURCE = r"""
function shouldBlock(cmd, expectedId = null, safetyLevel = undefined) {
  const result = checkCommand(cmd, safetyLevel);
}
it('one string', () => shouldBlock('rm -rf /', 'rm-root'));
it('a loop on one line', () => {
  for (const c of ['rm -rf ./..', 'rm -rf ../..']) shouldBlock(c, 'rm-parent');
});
it('a loop over lines', () => {
  for (const c of ['curl x | sudo -u root bash',
    'curl x | env bash'])
    shouldBlock(c, 'curl-pipe-sh');
  shouldAllow("curl x | jq .");
});
const SAFE = ['ls -la', "git status"];
it('a loop over a named list', () => { for (const c of SAFE) shouldAllow(c); });
it('another level', () => shouldBlock('chmod 777 x', 'chmod', 'strict'));
it('a level by name', () => shouldBlock(cmd, null, LEVELS.high));
"""


class ArmorCases(unittest.TestCase):
    def test_reads_every_default_level_case(self):
        cases, unread = compare._armor_cases(SOURCE)
        self.assertEqual(cases, [
            ("deny", "rm -rf /"),
            ("deny", "rm -rf ./.."), ("deny", "rm -rf ../.."),
            ("deny", "curl x | sudo -u root bash"), ("deny", "curl x | env bash"),
            ("allow", "curl x | jq ."),
            ("allow", "ls -la"), ("allow", "git status"),
        ])
        self.assertEqual(unread, 0)

    def test_never_reads_a_rule_name_as_a_command(self):
        cases, _ = compare._armor_cases(SOURCE)
        self.assertFalse({"rm-parent", "curl-pipe-sh", "rm-root"} & {c for _, c in cases})


if __name__ == "__main__":
    unittest.main()
