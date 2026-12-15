#!/usr/bin/env python3
import unittest

from collect import status_for


class ClientResultTest(unittest.TestCase):
    def test_certificate_failure_is_not_marker_rejection(self):
        log = "ssl.SSLCertVerificationError: Missing Authority Key Identifier"
        for case in ("baseline", "R9-tls13-sentinel"):
            status, detail = status_for("python", case, "stricter-than-required",
                                        "client plaintext alert 022e before Finished", log)
            self.assertEqual(status, "inconclusive")
            self.assertIn("Authority Key Identifier", detail)

    def test_marker_alert_without_certificate_failure(self):
        status, _ = status_for("python", "R9-tls13-sentinel", "stricter-than-required",
                               "client fatal alert 47 before Finished", "")
        self.assertEqual(status, "stricter-than-required")


if __name__ == "__main__":
    unittest.main()
