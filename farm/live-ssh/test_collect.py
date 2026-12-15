import unittest

from collect import rows, version


class LiveSSHTest(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(version("openssh", "OpenSSH_10.2p1 Ubuntu-2ubuntu3.8, OpenSSL 3.5.5"),
                         "10.2p1 Ubuntu-2ubuntu3.8")
        self.assertEqual(version("dropbear", "Dropbear v2026.95"), "2026.95")

    def test_includes_unsupported_c4(self):
        s = {"results": [{"id": case, "status": "pass"} for case in ("S1", "S2", "S3", "S4", "S5")]}
        c123 = {"results": [{"id": case, "variant": "first", "status": "pass"}
                             for case in ("C1", "C2", "C3")]}
        c4 = {"results": [{"id": "C4", "variant": "off-curve", "status": "not-supported"},
                          {"id": "C4", "variant": "infinity", "status": "not-supported"}]}
        got = list(rows("dropbear", "2026.95", (s, c123, c4), "2026-12-15"))
        self.assertEqual(len(got), 9)
        self.assertEqual(got[-1][:4], ("Dropbear current", "2026.95", "C4", "not-supported"))

    def test_missing_case_fails(self):
        with self.assertRaisesRegex(ValueError, "missing S1"):
            list(rows("openssh", "10.2p1", ({"results": []},), "2026-12-15"))


if __name__ == "__main__":
    unittest.main()
