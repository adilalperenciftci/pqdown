import pathlib
import tempfile
import unittest

from github_sarif import rewrite


class GitHubSARIFTest(unittest.TestCase):
    def test_endpoint_location_uses_target_file(self):
        with tempfile.TemporaryDirectory() as root:
            workspace = pathlib.Path(root)
            source = workspace / "pqdown-targets.txt"
            source.write_text("# local\nlocalhost:8472\n", encoding="utf-8")
            report = {"runs": [{"results": [{"locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "tls://localhost:8472"}}}], "properties": {"policy": "baseline"}}]}]}
            result = rewrite(report, source, workspace)["runs"][0]["results"][0]
            location = result["locations"][0]["physicalLocation"]
            self.assertEqual(location["artifactLocation"]["uri"], "pqdown-targets.txt")
            self.assertEqual(location["region"]["startLine"], 2)
            self.assertEqual(result["properties"], {"policy": "baseline", "endpoint": "localhost:8472", "protocol": "tls"})


if __name__ == "__main__":
    unittest.main()
