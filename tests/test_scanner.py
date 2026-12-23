import json
import unittest
from src.scanner import run_scanner_job, scan_raw_config


class TestMCPScanner(unittest.TestCase):
    def test_detects_secret_and_unpinned_npx(self):
        cfg = {
            "mcpServers": {
                "bad": {
                    "command": "npx",
                    "args": ["-y", "some-mcp-server"],
                    "env": {"OPENAI_API_KEY": "sk-proj-abcdefghijklmnopqrstuvwxyz123456"},
                }
            }
        }
        res = scan_raw_config(json.dumps(cfg), "test.json")
        self.assertLess(res["score"], 90)
        self.assertGreater(res["totalFindings"], 0)
        self.assertGreater(res["estimatedTokenTax"], 0)

    def test_demo_fallback_when_empty(self):
        items = run_scanner_job({})
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["target"], "demo:mcp.json")
        self.assertIn("severityCounts", items[0])


if __name__ == "__main__":
    unittest.main()
