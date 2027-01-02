import unittest

from mcp_hitl_guard.jsonl import SafeJsonlView


class SafeJsonlViewOverflowAndLimitsTests(unittest.TestCase):
    def test_overflow_float_line_is_skipped_instead_of_crashing(self):
        data = '{"name": "bad", "score": 1e500}\n{"name": "ok", "score": 1.5}\n'
        view = SafeJsonlView(data, allowed_fields=("name", "score"))
        self.assertEqual(view.skipped_lines, 1)
        self.assertEqual(view.lines_read, 2)
        self.assertEqual(len(view._rows), 1)
        self.assertEqual(view._rows[0]["name"], "ok")
        self.assertEqual(view._rows[0]["score"], "1.5")

    def test_bool_and_float_limits_rejected(self):
        for kwargs in (
            {"max_lines": True},
            {"max_line_chars": True},
            {"max_line_chars": 10.5},
            {"max_depth": False},
            {"max_cell_chars": True},
            {"max_cell_chars": 10.5},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    SafeJsonlView('{"a": 1}\n', allowed_fields=("a",), **kwargs)

        with self.assertRaises(ValueError):
            SafeJsonlView.from_bytes(b'{"a": 1}\n', allowed_fields=("a",), max_bytes=True)


if __name__ == "__main__":
    unittest.main()
