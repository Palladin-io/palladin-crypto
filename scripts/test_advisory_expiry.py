import unittest
from datetime import date

from check_advisory_expiry import expired_ignores


def policy(*advisories):
    return {"advisories": {"ignore": [{"id": advisory, "reason": "approved"} for advisory in advisories]}}


class AdvisoryExpiryTests(unittest.TestCase):
    def test_dalek_exception_expires_on_january_1(self):
        self.assertEqual(expired_ignores(policy("RUSTSEC-2026-0620"), date(2026, 12, 31)), [])
        self.assertEqual(expired_ignores(policy("RUSTSEC-2026-0620"), date(2027, 1, 1)), ["RUSTSEC-2026-0620"])

    def test_proc_macro_error2_exception_expires_on_march_31(self):
        self.assertEqual(expired_ignores(policy("RUSTSEC-2026-0173"), date(2027, 3, 30)), [])
        self.assertEqual(expired_ignores(policy("RUSTSEC-2026-0173"), date(2027, 3, 31)), ["RUSTSEC-2026-0173"])

    def test_an_exception_without_a_deadline_fails(self):
        self.assertEqual(expired_ignores(policy("RUSTSEC-2099-0001"), date(2026, 12, 9)), ["RUSTSEC-2099-0001"])

    def test_removing_exceptions_unblocks_builds(self):
        self.assertEqual(expired_ignores(policy(), date(2030, 1, 1)), [])


if __name__ == "__main__":
    unittest.main()
