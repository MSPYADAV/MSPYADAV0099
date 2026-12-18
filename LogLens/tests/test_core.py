import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from loglens.parser import parse_log_text
from loglens.security import enrich_events, filter_events, redact_text


class LogLensTests(unittest.TestCase):
    def test_parser_extracts_timestamp_and_severity(self):
        events = parse_log_text("2026-01-01 12:00:00 ERROR Database timed out\nplain continuation")
        self.assertEqual(events.iloc[0].severity, "ERROR")
        self.assertFalse(events.iloc[0].timestamp is None)
        self.assertEqual(events.iloc[1].severity, "INFO")

    def test_redaction_hides_common_secrets(self):
        output = redact_text("password=example-only user=a@example.com ip=203.0.113.42")
        self.assertNotIn("example-only", output)
        self.assertNotIn("a@example.com", output)
        self.assertNotIn("203.0.113.42", output)

    def test_repeated_failures_are_alerted_and_filterable(self):
        source = "\n".join(f"2026-01-01 12:00:0{i} ERROR Login failed" for i in range(3))
        events = enrich_events(parse_log_text(source))
        self.assertTrue(all("Repeated authentication failures" in alerts for alerts in events.alerts))
        self.assertEqual(len(filter_events(events, ["ERROR"])), 3)


if __name__ == "__main__":
    unittest.main()
