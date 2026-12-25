import unittest

from sentinel.cvss import CVSSError, is_valid_vector, roundup, score_vector, severity_from_score


class CVSSTests(unittest.TestCase):
    def test_known_base_scores(self):
        cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "High"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "Medium"),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.3, "Medium"),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", 3.1, "Low"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "None"),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "Low"),
        ]
        for vector, expected_score, expected_severity in cases:
            with self.subTest(vector=vector):
                result = score_vector(vector)
                self.assertEqual(result.base_score, expected_score)
                self.assertEqual(result.severity, expected_severity)

    def test_scope_changed_impact_and_privileges(self):
        # Changed scope uses PR:C values (L=0.68) and the 1.08 multiplier.
        unchanged = score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        changed = score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(unchanged.base_score, 8.8)
        self.assertEqual(changed.base_score, 9.9)
        self.assertEqual(changed.severity, "Critical")

    def test_roundup_follows_cvss_spec(self):
        self.assertEqual(roundup(4.0), 4.0)
        self.assertEqual(roundup(4.00002), 4.1)
        self.assertEqual(roundup(0.0), 0.0)
        self.assertEqual(roundup(6.099999), 6.1)
        self.assertEqual(roundup(6.11), 6.2)

    def test_vector_is_canonicalised(self):
        result = score_vector("CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N")
        self.assertEqual(result.vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertTrue(is_valid_vector(result.vector))

    def test_severity_boundaries(self):
        self.assertEqual(severity_from_score(0.0), "None")
        self.assertEqual(severity_from_score(0.1), "Low")
        self.assertEqual(severity_from_score(3.9), "Low")
        self.assertEqual(severity_from_score(4.0), "Medium")
        self.assertEqual(severity_from_score(6.9), "Medium")
        self.assertEqual(severity_from_score(7.0), "High")
        self.assertEqual(severity_from_score(8.9), "High")
        self.assertEqual(severity_from_score(9.0), "Critical")
        self.assertEqual(severity_from_score(10.0), "Critical")

    def test_invalid_vectors_raise(self):
        invalid = [
            "",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:X/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
            "garbage",
        ]
        for vector in invalid:
            with self.subTest(vector=vector):
                with self.assertRaises(CVSSError):
                    score_vector(vector)
                self.assertFalse(is_valid_vector(vector))


if __name__ == "__main__":
    unittest.main()
