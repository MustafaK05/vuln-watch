import unittest
from datetime import date

import vuln_watch as vw


def entry(**changes):
    base = {"cveID": "CVE-2026-1000", "vendorProject": "Microsoft", "product": "Windows",
            "vulnerabilityName": "Test bug", "dateAdded": "2026-12-01", "dueDate": "2026-12-22",
            "knownRansomwareCampaignUse": "Unknown"}
    return {**base, **changes}


ASSET = {"asset": "Laptops", "vendor": "microsoft", "product": "windows", "internet_facing": "no"}


class MatchTests(unittest.TestCase):
    def test_ignores_case(self):
        self.assertTrue(vw.matches(ASSET, entry()))

    def test_other_vendor(self):
        self.assertFalse(vw.matches(ASSET, entry(vendorProject="Apple")))

    def test_whole_words_only(self):
        self.assertFalse(vw.matches({**ASSET, "product": "Office"}, entry(product="OfficeScan")))

    def test_old_entries_are_skipped(self):
        self.assertEqual(vw.find_hits([ASSET], [entry()], date(2026, 12, 2)), [])
        self.assertEqual(len(vw.find_hits([ASSET], [entry()], date(2026, 12, 1))), 1)


class PriorityTests(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(vw.priority(True, True, None), "P1")
        self.assertEqual(vw.priority(True, False, 0.5), "P1")
        self.assertEqual(vw.priority(True, False, 0.49), "P2")
        self.assertEqual(vw.priority(False, True, 0.0), "P2")
        self.assertEqual(vw.priority(False, False, None), "P3")


class ReportTests(unittest.TestCase):
    def test_feed_text_cannot_add_markup(self):
        hits = vw.find_hits([ASSET], [entry(vulnerabilityName="a|b <img> [x](http://bad)")], date(2026, 1, 1))
        report = vw.render(vw.score(hits, {}), "2026-12-23", 90)
        self.assertIn("a\\|b &lt;img> \\[x\\](http://bad)", report)

    def test_most_urgent_first(self):
        kev = [entry(cveID="CVE-2026-1001"), entry(cveID="CVE-2026-1002", knownRansomwareCampaignUse="Known")]
        hits = vw.score(vw.find_hits([ASSET], kev, date(2026, 1, 1)), {})
        self.assertEqual([h["cve"] for h in hits], ["CVE-2026-1002", "CVE-2026-1001"])

    def test_empty_and_missing_scores(self):
        report = vw.render([], "2026-12-23", 90, epss_ok=False)
        self.assertIn("Nothing in the inventory matched", report)
        self.assertIn("EPSS scores were unavailable", report)


if __name__ == "__main__":
    unittest.main()
