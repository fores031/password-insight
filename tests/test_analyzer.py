"""Тесты локального анализатора (никаких сетевых вызовов)."""

from __future__ import annotations

import unittest

from analyzer.core import analyze


class AnalyzerTests(unittest.TestCase):
    def test_weak_password_gets_low_score(self) -> None:
        result = analyze("123456")
        self.assertLess(result.score, 30)
        self.assertIn("common_password", [f.id for f in result.findings])
        self.assertIn("keyboard_walk", [f.id for f in result.findings])

    def test_strong_password_gets_high_score(self) -> None:
        result = analyze("V7!mQz#9pLw2@Rs6")
        self.assertGreaterEqual(result.score, 75)
        self.assertEqual(len(result.charset_classes), 4)

    def test_personal_data_detected(self) -> None:
        result = analyze("ivan2020!", username="Ivan", birth_year="2020")
        ids = [f.id for f in result.findings]
        self.assertIn("personal_info", ids)
        self.assertIn("date_pattern", ids)

    def test_leetspeak_detected(self) -> None:
        result = analyze("p@ssw0rd")
        ids = [f.id for f in result.findings]
        self.assertIn("common_password", ids)
        self.assertIn("leet_only", ids)

    def test_result_is_json_serializable(self) -> None:
        result = analyze("Some-Pass-8391!")
        data = result.to_dict()
        self.assertIsInstance(data["findings"], list)
        self.assertIsInstance(data["score"], int)
        self.assertIn("ai_summary", data)

    def test_empty_password(self) -> None:
        result = analyze("")
        self.assertEqual(result.score, 0)
        self.assertIn("too_short", [f.id for f in result.findings])


if __name__ == "__main__":
    unittest.main()
