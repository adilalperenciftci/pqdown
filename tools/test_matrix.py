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
        self.assertEqual(counts, {"TLS clients": 315, "SSH clients": 132, "TLS servers": 55, "SSH servers": 21})
        builds = {(section, name, version) for section, name, version, *_ in self.rows}
        self.assertEqual(len(builds), 45)

    def test_sources(self):
        html = matrix.render(self.rows)
        self.assertEqual(html.count('<th scope="row">'), len(self.rows))
        self.assertEqual(len(re.findall(r"/blob/[a-f0-9]{40}/results/[^\"]+#L\d+", html)), len(self.rows))
        for _, _, version, case, status, _, date, path, line in self.rows:
            self.assertTrue(version and case and status)
            self.assertTrue(path.is_file() and line > 1)
            datetime.date.fromisoformat(date)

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
