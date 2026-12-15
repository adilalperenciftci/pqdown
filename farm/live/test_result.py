import unittest

from result import measured_row


class LiveResultTest(unittest.TestCase):
    def test_failed_measurement_is_recorded(self):
        report = {"results": [{"id": "A1", "status": "fail"}]}
        row = measured_row("go", "go version go1.27.5 linux/amd64", report, "2026-12-15")
        self.assertEqual(row, ("Go crypto/tls", "1.27.5", "A1", "fail", "2026-12-15",
                               "sh farm/live-go/refresh.sh"))

    def test_openssl_version_and_warning(self):
        report = {"results": [{"id": "A1", "status": "warn"}]}
        row = measured_row("openssl", "OpenSSL 3.5.10 1 Dec 2026", report, "2026-12-15")
        self.assertEqual(row[:4], ("OpenSSL", "3.5.10", "A1", "warn"))

    def test_rejects_invalid_status(self):
        report = {"results": [{"id": "A1", "status": "pass\tfalse"}]}
        with self.assertRaisesRegex(ValueError, "invalid A1 status"):
            measured_row("go", "go version go1.27.5 linux/amd64", report, "2026-12-15")


if __name__ == "__main__":
    unittest.main()
