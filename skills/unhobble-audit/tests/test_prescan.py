"""Unit tests for skills/unhobble-audit/scripts/prescan.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "prescan.py"


class PrescanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(self.root), *extra],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_detects_cross_harness_surfaces_signals_and_skips_secrets(self) -> None:
        (self.root / "CLAUDE.md").write_text(
            "# Rules\n"
            "CRITICAL: You MUST always double-check your work before answering.\n"
            "Try to include a summary if possible.\n"
            "Use <scratchpad> and think step-by-step.\n"
            "Always delegate every lookup to a sub-agent.\n"
            "Legacy workaround for claude-3.5; X now works differently.\n"
            "See `scripts/missing_helper.py` for details.\n",
            encoding="utf-8",
        )
        (self.root / ".cursor" / "rules").mkdir(parents=True)
        (self.root / ".cursor" / "rules" / "style.mdc").write_text("NEVER use bullets.\n", encoding="utf-8")
        (self.root / "GEMINI.md").write_text("# Antigravity rules\n", encoding="utf-8")
        (self.root / ".github").mkdir(parents=True)
        (self.root / ".github" / "copilot-instructions.md").write_text("Follow repo tests.\n", encoding="utf-8")

        (self.root / "agent.py").write_text(
            "MAX_TURNS = 12\n"
            "budget_tokens = 4096\n"
            "tool_choice = 'any'\n"
            "tokens_remaining = 6000\n"
            "open('notes.md', 'a').write('hi')\n",
            encoding="utf-8",
        )
        # Test files should be excluded from harness code signals by default
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test_demo.py").write_text("import time\ntime.sleep(5)\n", encoding="utf-8")

        # Sensitive files must never be opened or reported as findings
        (self.root / ".env").write_text("CRITICAL MUST SECRET_KEY=12345\n", encoding="utf-8")
        (self.root / ".mcp.json").write_text('{"mcpServers":{"x":{"env":{"TOKEN":"abc"}}}}', encoding="utf-8")

        res = self._run("--mode", "full", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)

        harnesses = set(data["inventory"]["harnesses_detected"])
        for expected in ("claude-code", "cursor", "antigravity-gemini", "copilot"):
            self.assertIn(expected, harnesses)

        self.assertEqual(data["inventory"]["code_files_count"], 1)
        self.assertNotIn("fire_then_poll", data["harness_signals"])

        excluded = set(data["exclusions"]["sensitive_files_skipped"])
        self.assertIn(".env", excluded)
        self.assertIn(".mcp.json", excluded)
        self.assertNotIn("SECRET_KEY", res.stdout)

        stale_refs = [item["ref"] for item in data["stale_path_candidates"]]
        self.assertIn("scripts/missing_helper.py", stale_refs)

        for key in (
            "pressure_caps",
            "hedge_on_requirement",
            "verification_ritual",
            "reasoning_scaffold",
            "delegation_mandate",
            "dated_model_fossil",
            "migration_relative_phrasing",
            "cadence_or_cap",
        ):
            self.assertIn(key, data["prompt_signals"])
        for key in ("step_or_turn_cap", "thinking_fossil", "forced_tool_choice", "countdown_injection", "non_idempotent_append"):
            self.assertIn(key, data["harness_signals"])

    def test_skips_symlinks(self) -> None:
        outside = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
        try:
            outside.write("CRITICAL MUST NEVER\n")
            outside.close()
            os.symlink(outside.name, self.root / "CLAUDE.md")
            res = self._run("--mode", "prompt", "--format", "json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["inventory"]["prompt_files_count"], 0)
            self.assertIn("CLAUDE.md", data["exclusions"]["symlinks_skipped"])
        finally:
            os.unlink(outside.name)

    def test_markdown_output_on_clean_repo(self) -> None:
        (self.root / "AGENTS.md").write_text(
            "# Project Guide\nRun pytest before committing.\n",
            encoding="utf-8",
        )
        res = self._run("--mode", "prompt", "--format", "markdown")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Unhobble Pre-Scan Summary", res.stdout)
        self.assertIn("codex-agents", res.stdout)
        self.assertIn("None matched deterministic pre-scan regexes.", res.stdout)


if __name__ == "__main__":
    unittest.main()
