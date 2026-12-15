import datetime
import re
import unittest
from collections import Counter

import matrix


class MatrixTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = list(matrix.cells())

    def test_coverage(self):
        counts = Counter(row[0] for row in self.rows)
        self.assertEqual(counts, {"TLS clients": 395, "SSH clients": 132, "TLS servers": 57, "SSH servers": 39,
                                  "Archived TLS fixtures": 166})
        builds = {(section, name, version) for section, name, version, *_ in self.rows}
        self.assertEqual(len(builds), 75)

    def test_sources(self):
        html = matrix.render(self.rows)
        self.assertEqual(html.count('<th scope="row">'), len(self.rows))
        self.assertEqual(len(re.findall(r"/blob/[a-f0-9]{40}/(?:results|docs)/[^\"]+#L\d+", html)), len(self.rows))
        for _, _, version, case, status, _, date, path, line in self.rows:
            self.assertTrue(version and case and status)
            self.assertTrue(path.is_file() and line > 1)
            datetime.date.fromisoformat(date)

    def test_dates_and_result_terms(self):
        html = matrix.render(self.rows)
        for term in ("match means", "inconclusive means", "no-pq-share means", "stricter-than-required means"):
            self.assertIn(term, html)
        self.assertIn("TLS clients<small>Measured and source dates: 2026-12-09 to", html)
        dates = [row[6] for row in self.rows if row[0] == "TLS servers"]
        self.assertIn(f"TLS servers<small>Measured: {min(dates)} to {max(dates)} UTC", html)
        live = {(row[0], row[1], row[2]) for row in self.rows
                if row[7].relative_to(matrix.ROOT).as_posix().startswith("results/live-")}
        self.assertEqual(html.count(" · weekly</summary>"), len(live))

    def test_archive(self):
        rows = list(matrix.archived_tls())
        self.assertEqual([row[3] for row in rows if row[1] == "go-alternate"], ["A4"])
        self.assertFalse(any(row[4] == "-" for row in rows))

    def test_individual_builds(self):
        keys = Counter(matrix.build_id(*row[:3]) for row in self.rows)
        for key, count in keys.items():
            html = matrix.render(self.rows, key)
            self.assertEqual(html.count('<th scope="row">'), count)
            self.assertEqual(html.count("<details "), 1)
            self.assertIn(f'--build {key} &gt; build.html', html)
        with self.assertRaises(ValueError):
            matrix.render(self.rows, "missing")

    def test_ambiguous_build(self):
        first = list(self.rows[0])
        second = first.copy()
        second[1] = first[1].upper()
        second[3] = "new-case"
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            matrix.render([first, second])

    def test_expectation(self):
        row = {"match": "yes", "case": "baseline", "observed": "1", "expected": "1"}
        self.assertEqual(matrix.ssh_result(row)[0], "match")
        row.update(case="other", observation="unexpected response")
        self.assertEqual(matrix.ssh_result(row)[0], "observation")
        row.update(match="no")
        self.assertEqual(matrix.ssh_result(row)[0], "mismatch")

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            matrix.render([self.rows[0], self.rows[0]])

    def test_escaping(self):
        row = list(self.rows[0])
        row[1] = row[5] = "<script>"
        html = matrix.render([row])
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main()
