"""prep.py of the NodeGoat benchmark: how it takes comments out, and the shape of its flaw list. No network."""
import importlib.util
import os
import unittest

PREP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench", "review", "nodegoat", "prep.py")
spec = importlib.util.spec_from_file_location("nodegoat_prep", PREP)
prep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prep)


class StripJs(unittest.TestCase):
    def test_comments_go_code_stays(self):
        src = ('const db = "mongodb://localhost:27017/x"; // the URL is a string\n'
               "const re = /([0-9]+)+\\#/; // a regex literal with a # in it\n"
               "/* Fix for A1\nconst safe = parseInt(x);\n*/\n"
               "const t = `a // not a comment ${x}`;\n"
               "const q = a / b; // division\n")
        out = prep.strip_js(src)
        self.assertEqual(out.count("\n"), src.count("\n"))  # the line count is kept for the step that drops lines
        self.assertIn('"mongodb://localhost:27017/x";', out)
        self.assertIn("/([0-9]+)+\\#/;", out)
        self.assertIn("`a // not a comment ${x}`", out)
        self.assertIn("const q = a / b;", out)
        for gone in ("the URL is a string", "Fix for A1", "parseInt", "division", "regex literal"):
            self.assertNotIn(gone, out)

    def test_html_comments_go(self):
        src = '<form>\n<!-- Fix for A8 - CSRF -->\n<!--\n<input name="_csrf">\n-->\n<button>Submit</button>\n'
        out = prep.strip_html(src)
        self.assertEqual(out.count("\n"), src.count("\n"))
        self.assertNotIn("_csrf", out)
        self.assertNotIn("Fix for", out)
        self.assertIn("<button>Submit</button>", out)


class Flaws(unittest.TestCase):
    def test_shape(self):
        ids = [fid for fid, _, _ in prep.FLAWS]
        self.assertEqual(len(ids), len(set(ids)))
        for fid, cwes, places in prep.FLAWS:
            self.assertTrue(cwes and all(isinstance(c, int) for c in cwes), fid)
            self.assertTrue(places, fid)
            for rel, piece in places:
                self.assertNotIn("\\\\", rel)
                self.assertTrue(piece.strip(), fid)
            # no place may name a file the copy drops
            for rel, _ in places:
                self.assertFalse(any(rel == d or rel.startswith(d + "/") for d in prep.DROP), (fid, rel))


if __name__ == "__main__":
    unittest.main()
