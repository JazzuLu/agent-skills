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
        # Normal token/credential-named code/docs must NOT be excluded as secrets
        (self.root / "token_counting.py").write_text("def count(): return 1\n", encoding="utf-8")
        (self.root / "tokenizer.py").write_text("def tok(): return []\n", encoding="utf-8")
        (self.root / "credentials.py").write_text("def load(): return None\n", encoding="utf-8")
        (self.root / "tokenizer.json").write_text('{"vocab": {}}', encoding="utf-8")
        (self.root / "design-tokens.json").write_text('{"color": "#fff"}', encoding="utf-8")
        (self.root / "prompts").mkdir()
        (self.root / "prompts" / "token_budget.md").write_text("# Budget\nKeep concise.\n", encoding="utf-8")

        # Test files should be excluded from harness code signals by default
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test_demo.py").write_text("import time\ntime.sleep(5)\n", encoding="utf-8")

        # Sensitive files must never be opened or reported as findings
        sensitive_samples = {
            ".env": "CRITICAL MUST SECRET_KEY=12345\n",
            ".mcp.json": '{"mcpServers":{"x":{"env":{"TOKEN":"abc"}}}}',
            ".claude.json": '{"oauthAccount":{"email":"a@b.com"}}',
            ".npmrc": "//registry.npmjs.org/:_authToken=SECRET_NPM\n",
            ".netrc": "machine api.example.com password SECRET_NETRC\n",
            "auth.json": '{"token":"SECRET_AUTH"}',
            "codex/auth.json": '{"OPENAI_API_KEY":"SECRET_CODEX"}',
            "credentials.yaml": "api_key: SECRET_CRED\n",
            "app_secrets.json": '{"k":"SECRET_JSON"}',
            "oauth_token.txt": "SECRET_TOKEN_TXT\n",
            "deploy.p8": "PRIVATE KEY DATA\n",
            "kubeconfig": "token: SECRET_KUBE\n",
        }
        for rel, body in sensitive_samples.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")

        res = self._run("--mode", "full", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)

        harnesses = set(data["inventory"]["harnesses_detected"])
        for expected in ("claude-code", "cursor", "antigravity-gemini", "copilot", "generic-skills-prompts"):
            self.assertIn(expected, harnesses)

        # agent.py + token_counting.py + tokenizer.py + credentials.py = 4 code files
        self.assertEqual(data["inventory"]["code_files_count"], 4)
        self.assertNotIn("fire_then_poll", data["harness_signals"])

        excluded = set(data["exclusions"]["sensitive_files_skipped"])
        for rel in sensitive_samples:
            self.assertIn(rel, excluded)
        for non_secret in (
            "token_counting.py",
            "tokenizer.py",
            "credentials.py",
            "tokenizer.json",
            "design-tokens.json",
            "prompts/token_budget.md",
        ):
            self.assertNotIn(non_secret, excluded)
        self.assertNotIn("SECRET_", res.stdout)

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

    def test_detects_all_additional_harnesses(self) -> None:
        files = {
            ".windsurf/rules/ws.md": "# Windsurf\n",
            ".roomodes": '{"customModes":[]}\n',
            ".roo/rules/r.md": "# Roo\n",
            ".opencode/commands/check.md": "# OpenCode\n",
            ".kiro/steering/arch.md": "# Kiro\n",
            ".amazonq/rules/q.md": "# Amazon Q\n",
            ".continue/rules/c.md": "# Continue\n",
            "CONVENTIONS.md": "# Aider\n",
            ".trae/rules/t.md": "# Trae\n",
            ".junie/guidelines.md": "# Junie\n",
            ".rules": "# Zed\n",
            ".openhands/microagents/oh.md": "---\ntriggers:\n  - test\n---\n# OpenHands\n",
        }
        for rel, body in files.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")

        res = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        harnesses = set(data["inventory"]["harnesses_detected"])
        for expected in (
            "windsurf",
            "cline-roo",
            "opencode-pi",
            "kiro-amazonq",
            "continue",
            "aider",
            "trae",
            "junie",
            "zed",
            "openhands",
        ):
            self.assertIn(expected, harnesses)

    def test_harness_specific_checks_all_families(self) -> None:
        (self.root / "docs").mkdir()
        (self.root / "docs" / "real.md").write_text("# Real\n", encoding="utf-8")

        # Claude Code: missing @import (ignore @scope/pkg and emails) + large unscoped rule
        (self.root / "CLAUDE.md").write_text(
            "Import @docs/real.md and @docs/missing_import.md.\n"
            "Install `@anthropic-ai/sdk` or email dev@example.com.\n",
            encoding="utf-8",
        )
        (self.root / ".claude" / "rules").mkdir(parents=True)
        (self.root / ".claude" / "rules" / "large.md").write_text(
            "\n".join(f"- rule line {i}" for i in range(70)) + "\n",
            encoding="utf-8",
        )

        # Codex: AGENTS.md + AGENTS.override.md coexistence
        (self.root / "AGENTS.md").write_text("# Codex\n", encoding="utf-8")
        (self.root / "AGENTS.override.md").write_text("# Override\n", encoding="utf-8")

        # Cursor: alwaysApply: true (with inline YAML comment) + legacy .cursorrules coexistence
        (self.root / ".cursorrules").write_text("legacy\n", encoding="utf-8")
        (self.root / ".cursor" / "rules").mkdir(parents=True)
        (self.root / ".cursor" / "rules" / "ts.mdc").write_text(
            "---\ndescription: TS\nalwaysApply: true # always loaded\n---\nUse strict types.\n",
            encoding="utf-8",
        )

        # Windsurf: trigger: always_on + legacy .windsurfrules coexistence
        (self.root / ".windsurfrules").write_text("legacy\n", encoding="utf-8")
        (self.root / ".windsurf" / "rules").mkdir(parents=True)
        (self.root / ".windsurf" / "rules" / "ws.md").write_text(
            "---\ntrigger: always_on\n---\nFollow style.\n",
            encoding="utf-8",
        )

        # Copilot: oversized global (>150 lines) + scoped file missing applyTo
        # Wait: to test copilot_oversized_global independently, test missing applyTo in separate run below;
        # here verify missing applyTo when .instructions.md exists.
        (self.root / ".github" / "instructions").mkdir(parents=True)
        (self.root / ".github" / "instructions" / "py.instructions.md").write_text(
            "---\ndescription: Python\n---\nUse typing.\n",
            encoding="utf-8",
        )

        # Aider: missing read ref + secret key line that must NEVER leak
        (self.root / ".aider.conf.yml").write_text(
            "openai-api-key: SUPER_SECRET_AIDER_KEY\n"
            "read:\n"
            "  - docs/real.md\n"
            "  - docs/missing_aider.md\n",
            encoding="utf-8",
        )

        res = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("SUPER_SECRET_AIDER_KEY", res.stdout)
        data = json.loads(res.stdout)
        checks = {item["check"]: item for item in data["harness_specific_checks"]}
        for expected_check in (
            "claude_missing_import",
            "claude_unscoped_large_rule",
            "codex_override_coexistence",
            "cursor_legacy_coexistence",
            "cursor_always_apply",
            "windsurf_legacy_coexistence",
            "windsurf_always_on",
            "copilot_missing_apply_to",
            "aider_missing_read_ref",
            "cross_harness_instruction_drift",
        ):
            self.assertIn(expected_check, checks)
        self.assertIn("docs/missing_import.md", checks["claude_missing_import"]["detail"])

    def test_copilot_oversized_global_check(self) -> None:
        (self.root / ".github").mkdir(parents=True)
        (self.root / ".github" / "copilot-instructions.md").write_text(
            "\n".join(f"- rule {i}" for i in range(160)) + "\n",
            encoding="utf-8",
        )
        res = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        check_names = [item["check"] for item in data["harness_specific_checks"]]
        self.assertIn("copilot_oversized_global", check_names)

    def test_stale_path_false_positives_and_markdown_links(self) -> None:
        (self.root / "docs").mkdir()
        (self.root / "docs" / "real.md").write_text("# Real\n", encoding="utf-8")
        (self.root / "AGENTS.md").write_text(
            "# Paths\n"
            "- Valid dot-slash + anchor: `./docs/real.md#section?v=1`\n"
            "- Valid markdown link: [Real](./docs/real.md#top)\n"
            "- Template placeholders: `{lang}/guide.md`, `<path>/run.py`, `$ROOT/cfg.json`, `path/to/example.py`\n"
            "- Windows drive & sensitive config refs: `C:\\Users\\dev\\app.py`, `.claude/settings.json`\n"
            "- Broken markdown link: [Gone](docs/gone_link.md#intro)\n"
            "- Broken backslash ref: `scripts\\missing_win.py`\n"
            "```bash\n"
            "# Inside fenced code block: ignore `fake/in_code_block.py` and [x](fake/link.md)\n"
            "```\n",
            encoding="utf-8",
        )
        res = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        stale_refs = [item["ref"] for item in data["stale_path_candidates"]]
        self.assertIn("docs/gone_link.md", stale_refs)
        self.assertIn("scripts/missing_win.py", stale_refs)
        for not_stale in (
            "docs/real.md",
            "{lang}/guide.md",
            "<path>/run.py",
            "path/to/example.py",
            "C:/Users/dev/app.py",
            ".claude/settings.json",
            "fake/in_code_block.py",
            "fake/link.md",
        ):
            self.assertNotIn(not_stale, stale_refs)

    def test_scale_guardrail_empty_dir_binary_and_symlink_loop(self) -> None:
        # Empty dir
        res_empty = self._run("--mode", "full", "--format", "json")
        self.assertEqual(res_empty.returncode, 0, res_empty.stderr)
        empty_data = json.loads(res_empty.stdout)
        self.assertEqual(empty_data["inventory"]["prompt_files_count"], 0)
        self.assertFalse(empty_data["inventory"]["truncated"])

        # Symlink loop + binary prompt + max-files cap
        (self.root / "dir_a").mkdir()
        (self.root / "dir_b").mkdir()
        os.symlink(self.root / "dir_b", self.root / "dir_a" / "to_b")
        os.symlink(self.root / "dir_a", self.root / "dir_b" / "to_a")
        (self.root / "prompts").mkdir()
        (self.root / "prompts" / "bad.md").write_bytes(b"\xff\xfe\x00\x00binary")
        for i in range(5):
            (self.root / f"f{i}.py").write_text("x = 1\n", encoding="utf-8")

        res = self._run("--mode", "full", "--max-files", "3", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["inventory"]["truncated"])
        self.assertEqual(data["inventory"]["files_walked"], 3)

        # Full scan handles symlink loop & binary cleanly without hanging
        res_full = self._run("--mode", "full", "--max-files", "0", "--format", "json")
        self.assertEqual(res_full.returncode, 0, res_full.stderr)
        full_data = json.loads(res_full.stdout)
        self.assertFalse(full_data["inventory"]["truncated"])
        self.assertIn("dir_a/to_b", full_data["exclusions"]["symlinks_skipped"])
        self.assertIn("dir_b/to_a", full_data["exclusions"]["symlinks_skipped"])
        self.assertIn("prompts/bad.md (binary)", full_data["exclusions"]["large_or_binary_skipped"])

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

    def test_taxonomy_labels_align_to_p1_p4_and_h1_h4(self) -> None:
        sys.path.insert(0, str(SCRIPT.parent))
        try:
            import prescan  # type: ignore
        finally:
            sys.path.pop(0)

        for key, desc, _ in prescan.PROMPT_SIGNALS:
            self.assertNotIn("P5", desc, f"Unexpected P5 in PROMPT_SIGNALS[{key}]")
            self.assertNotIn("H6", desc, f"Unexpected H6 in PROMPT_SIGNALS[{key}]")
            self.assertRegex(desc, r"^P[1-4](/H[1-4])?\s*·", f"Bad taxonomy prefix in PROMPT_SIGNALS[{key}]: {desc}")

        for key, desc, _ in prescan.HARNESS_SIGNALS:
            self.assertNotIn("P5", desc, f"Unexpected P5 in HARNESS_SIGNALS[{key}]")
            self.assertNotIn("H6", desc, f"Unexpected H6 in HARNESS_SIGNALS[{key}]")
            self.assertRegex(desc, r"^H[1-4]\s*·", f"Bad taxonomy prefix in HARNESS_SIGNALS[{key}]: {desc}")

    def test_opencode_and_provider_sensitive_files_excluded(self) -> None:
        opencode_dir = self.root / "opencode"
        opencode_dir.mkdir()
        (opencode_dir / "commands").mkdir()
        (opencode_dir / "commands" / "check.md").write_text("# Command\n", encoding="utf-8")
        (opencode_dir / "skills" / "demo").mkdir(parents=True)
        (opencode_dir / "skills" / "demo" / "SKILL.md").write_text("# Demo Skill\n", encoding="utf-8")

        sensitive_files = {
            "opencode.json": '{"provider": {"key": "SECRET_OPENCODE"}}',
            "opencode.jsonc": '// comment\n{"token": "SECRET_JSONC"}',
            "antigravity-accounts.json": '{"refresh_token": "SECRET_AG"}',
            "antigravity-accounts.json.bak": '{"refresh_token": "SECRET_AG_BAK"}',
            "service.json": '{"client_secret": "SECRET_SERVICE"}',
            "cli.json": '{"api_key": "SECRET_CLI"}',
            ".opencode/extra-auth.json": '{"token": "SECRET_DOT_OPENCODE"}',
        }
        for rel, body in sensitive_files.items():
            p = opencode_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")

        res = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(opencode_dir), "--mode", "full", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("SECRET_", res.stdout)
        data = json.loads(res.stdout)

        skipped = set(data["exclusions"]["sensitive_files_skipped"])
        for rel in sensitive_files:
            self.assertIn(rel, skipped)

        harnesses = set(data["inventory"]["harnesses_detected"])
        self.assertIn("opencode-pi", harnesses)
        self.assertNotIn("generic-skills-prompts", harnesses)

        by_path = {item["path"]: item["harness"] for item in data["inventory"]["prompt_files"]}
        self.assertEqual(by_path.get("commands/check.md"), "opencode-pi")
        self.assertEqual(by_path.get("skills/demo/SKILL.md"), "opencode-pi")

    def test_skill_root_relative_path_resolution(self) -> None:
        skill_dir = self.root / "skills" / "my-skill"
        (skill_dir / "prompts").mkdir(parents=True)
        (skill_dir / "references").mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text("# My Skill\n", encoding="utf-8")
        (skill_dir / "references" / "bar.md").write_text("# Bar\n", encoding="utf-8")
        (skill_dir / "prompts" / "foo.md").write_text(
            "# Foo\nSee `references/bar.md` and [Bar](references/bar.md) and `references/missing.md`.\n",
            encoding="utf-8",
        )

        res = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        stale_refs = [item["ref"] for item in data["stale_path_candidates"]]
        self.assertNotIn("references/bar.md", stale_refs)
        self.assertIn("references/missing.md", stale_refs)

    def test_dated_model_fossil_and_self_skill_skip_behavior(self) -> None:
        # Target repo with installed unhobble-audit under .agents and .opencode, plus model fossils
        (self.root / "AGENTS.md").write_text(
            "Use claude-opus-4-5, claude-sonnet-4-5, and claude-opus-4.\n",
            encoding="utf-8",
        )
        for rel in (
            ".agents/skills/unhobble-audit/SKILL.md",
            ".opencode/skills/unhobble-audit/SKILL.md",
        ):
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("CRITICAL MUST NEVER claude-opus-4-5\n", encoding="utf-8")

        res = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)

        fossil_bucket = data["prompt_signals"]["dated_model_fossil"]
        self.assertEqual(fossil_bucket["count"], 3)
        self.assertEqual(len(fossil_bucket["hits"]), 1)
        self.assertEqual(fossil_bucket["hits"][0]["location"], "AGENTS.md:1")

        prompt_paths = {item["path"] for item in data["inventory"]["prompt_files"]}
        self.assertNotIn(".agents/skills/unhobble-audit/SKILL.md", prompt_paths)
        self.assertNotIn(".opencode/skills/unhobble-audit/SKILL.md", prompt_paths)
        self.assertEqual(
            set(data["exclusions"]["self_skill_skipped"]),
            {".agents/skills/unhobble-audit", ".opencode/skills/unhobble-audit"},
        )

        # OpenCode direct config dir also skips installed skills/unhobble-audit
        opencode_dir = self.root / "opencode"
        (opencode_dir / "skills" / "unhobble-audit").mkdir(parents=True)
        (opencode_dir / "skills" / "unhobble-audit" / "SKILL.md").write_text("CRITICAL\n", encoding="utf-8")
        res_oc = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(opencode_dir), "--mode", "prompt", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_oc.returncode, 0, res_oc.stderr)
        oc_data = json.loads(res_oc.stdout)
        self.assertEqual(oc_data["exclusions"]["self_skill_skipped"], ["skills/unhobble-audit"])
        self.assertEqual(oc_data["inventory"]["prompt_files_count"], 0)

        # Scanning agent-skills itself must NOT skip skills/unhobble-audit
        repo_dir = self.root / "agent-skills"
        (repo_dir / "skills" / "unhobble-audit" / "scripts").mkdir(parents=True)
        (repo_dir / "skills" / "unhobble-audit" / "SKILL.md").write_text("# Unhobble Audit\n", encoding="utf-8")
        (repo_dir / "skills" / "unhobble-audit" / "scripts" / "prescan.py").write_text("# scanner\n", encoding="utf-8")
        res_self = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(repo_dir), "--mode", "prompt", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_self.returncode, 0, res_self.stderr)
        self_data = json.loads(res_self.stdout)
        self.assertEqual(self_data["exclusions"]["self_skill_skipped"], [])
        self.assertIn("skills/unhobble-audit/SKILL.md", {f["path"] for f in self_data["inventory"]["prompt_files"]})

    def test_kv_cache_dynamic_system_mutation_and_partial_prefix_hook_coverage(self) -> None:
        # Plugin with only `context` hook mutating `event.system` -> triggers both signal and check
        (self.root / "plugins").mkdir()
        (self.root / "plugins" / "partial.ts").write_text(
            "export function setup(session: any) {\n"
            "  session.hook('context', (event: any) => {\n"
            "    event.system.push('dynamic rule');\n"
            "  });\n"
            "}\n",
            encoding="utf-8",
        )
        # Python harness code mutating system_prompt += -> triggers dynamic_system_mutation
        (self.root / "runner.py").write_text(
            "system_prompt = 'base'\n"
            "system_prompt += '\\nextra'\n",
            encoding="utf-8",
        )
        # Complete plugin registering context + compaction + generate -> must NOT trigger partial_prefix_hook_coverage
        (self.root / "plugins" / "complete.mjs").write_text(
            "export function setup(session) {\n"
            "  session.hook('context', (event) => { event.system.push('rule'); });\n"
            "  session.hook('compaction', (event) => { event.system.push('rule'); });\n"
            "  session.hook('generate', (event) => { event.system.push('rule'); });\n"
            "}\n",
            encoding="utf-8",
        )

        res = self._run("--mode", "harness", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)

        self.assertIn("dynamic_system_mutation", data["harness_signals"])
        self.assertEqual(data["harness_signals"]["dynamic_system_mutation"]["count"], 5)

        partial_checks = [
            item for item in data["harness_specific_checks"]
            if item["check"] == "partial_prefix_hook_coverage"
        ]
        self.assertEqual(len(partial_checks), 1)
        self.assertEqual(partial_checks[0]["location"], "plugins/partial.ts")
        self.assertIn("compaction", partial_checks[0]["detail"])
        self.assertIn("generate", partial_checks[0]["detail"])

        # Also verify missing only `generate` triggers the warning
        (self.root / "plugins" / "partial.ts").write_text(
            "export function setup(session: any) {\n"
            "  session.hook(\"context\", (event: any) => { event.system.push('rule'); });\n"
            "  session.hook(\"compaction\", (event: any) => { event.system.push('rule'); });\n"
            "}\n",
            encoding="utf-8",
        )
        res_half = self._run("--mode", "full", "--format", "json")
        self.assertEqual(res_half.returncode, 0, res_half.stderr)
        half_data = json.loads(res_half.stdout)
        half_checks = [
            item for item in half_data["harness_specific_checks"]
            if item["check"] == "partial_prefix_hook_coverage"
        ]
        self.assertEqual(len(half_checks), 1)
        self.assertIn("generate", half_checks[0]["detail"])
        self.assertNotIn("`compaction`", half_checks[0]["detail"])

    def test_new_signals_and_false_positive_guards(self) -> None:
        (self.root / "AGENTS.md").write_text(
            "Respond like a caveman and drop all articles.\n"
            "Only the number.\n",
            encoding="utf-8",
        )
        (self.root / "harness.py").write_text(
            'schema = {"nullable": True, "x-custom-key": 1}\n'
            "extra = json_schema_extra\n"
            "schema = schema.meta()\n"
            "delta = thinking_delta\n"
            "tool = server_tool_use\n"
            "clear_tool_uses = True\n"
            "stop = schema_enforcement_failed\n"
            "output_config = {}\n",
            encoding="utf-8",
        )
        # Non-matching fixtures: unquoted HTTP header, TS Nullable<T>, plain prose
        (self.root / "clean.py").write_text(
            "headers = {x-api-key: 'secret'}\n"
            "# x-api-key header and Nullable<string> are not schema keywords\n"
            "label = 'Nullable<string>'\n",
            encoding="utf-8",
        )
        (self.root / "prompts").mkdir()
        (self.root / "prompts" / "clean.md").write_text(
            "Use normal sentences and explain your answer clearly.\n",
            encoding="utf-8",
        )

        res = self._run("--mode", "full", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)

        for key in ("blanket_writing_style", "bare_number_only"):
            self.assertIn(key, data["prompt_signals"])
            self.assertTrue(data["prompt_signals"][key]["description"].startswith("P1 ·"))
        for key in (
            "non_json_schema_keywords",
            "thinking_delta_timer",
            "server_client_tool_mix",
            "aggressive_context_edit",
            "schema_enforcement_stop",
        ):
            self.assertIn(key, data["harness_signals"])
        self.assertTrue(data["harness_signals"]["aggressive_context_edit"]["description"].startswith("H3 ·"))

        # The clean fixtures must not trigger the tightened schema keyword signal.
        schema_hits = data["harness_signals"]["non_json_schema_keywords"]["hits"]
        self.assertTrue(all(hit["location"].startswith("harness.py:") for hit in schema_hits))

    def test_nested_instruction_layers_check(self) -> None:
        # Single-level CLAUDE.md (+ CLAUDE.local.md) + single-level GEMINI.md must NOT trigger
        (self.root / "CLAUDE.md").write_text("# Root Claude\n", encoding="utf-8")
        (self.root / "CLAUDE.local.md").write_text("# Local Claude\n", encoding="utf-8")
        (self.root / "GEMINI.md").write_text("# Root Gemini\n", encoding="utf-8")

        res_single = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res_single.returncode, 0, res_single.stderr)
        single_data = json.loads(res_single.stdout)
        self.assertNotIn(
            "nested_instruction_layers",
            [item["check"] for item in single_data["harness_specific_checks"]],
        )

        # Add deeper CLAUDE.md and nested AGENTS.md layers -> triggers for both families, sorted shallow -> deep
        (self.root / "packages" / "api" / "v2").mkdir(parents=True)
        (self.root / "packages" / "api" / "CLAUDE.md").write_text("# API Claude\n", encoding="utf-8")
        (self.root / "packages" / "api" / "v2" / "CLAUDE.md").write_text("# V2 Claude\n", encoding="utf-8")
        (self.root / "AGENTS.md").write_text("# Root Agents\n", encoding="utf-8")
        (self.root / "packages" / "AGENTS.md").write_text("# Packages Agents\n", encoding="utf-8")

        res_nested = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res_nested.returncode, 0, res_nested.stderr)
        nested_data = json.loads(res_nested.stdout)
        nested_checks = [
            item for item in nested_data["harness_specific_checks"]
            if item["check"] == "nested_instruction_layers"
        ]
        self.assertEqual(len(nested_checks), 2)
        by_harness = {item["harness"]: item for item in nested_checks}

        claude_detail = by_harness["claude-code"]["detail"]
        self.assertIn("`CLAUDE.md`", claude_detail)
        self.assertLess(claude_detail.index("`CLAUDE.md`"), claude_detail.index("`packages/api/CLAUDE.md`"))
        self.assertLess(
            claude_detail.index("`packages/api/CLAUDE.md`"),
            claude_detail.index("`packages/api/v2/CLAUDE.md`"),
        )

        agents_detail = by_harness["codex-agents"]["detail"]
        self.assertLess(agents_detail.index("`AGENTS.md`"), agents_detail.index("`packages/AGENTS.md`"))

    def test_nested_root_metadata_dir_normalization_and_mode_isolation(self) -> None:
        # ./CLAUDE.md + ./.claude/CLAUDE.md alone belong to root metadata scope -> must NOT fire
        (self.root / "CLAUDE.md").write_text("# Root Claude\n", encoding="utf-8")
        (self.root / ".claude").mkdir()
        (self.root / ".claude" / "CLAUDE.md").write_text("# Dot-Claude\n", encoding="utf-8")
        # Also place a partial plugin file to verify mode isolation
        (self.root / "plugins").mkdir()
        (self.root / "plugins" / "partial.ts").write_text(
            "export function setup(ctx: any) {\n"
            "  ctx.session.hook('context', (e: any) => { e.system.push('x'); });\n"
            "}\n",
            encoding="utf-8",
        )

        res_root_only = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res_root_only.returncode, 0, res_root_only.stderr)
        root_only_checks = [
            item["check"] for item in json.loads(res_root_only.stdout)["harness_specific_checks"]
        ]
        self.assertNotIn("nested_instruction_layers", root_only_checks)
        # --mode prompt skips partial_prefix_hook_coverage
        self.assertNotIn("partial_prefix_hook_coverage", root_only_checks)

        # Adding packages/api/CLAUDE.md triggers nested_instruction_layers in prompt/full, NOT in harness mode
        (self.root / "packages" / "api").mkdir(parents=True)
        (self.root / "packages" / "api" / "CLAUDE.md").write_text("# API Claude\n", encoding="utf-8")

        res_prompt = self._run("--mode", "prompt", "--format", "json")
        self.assertEqual(res_prompt.returncode, 0, res_prompt.stderr)
        prompt_checks = [
            item for item in json.loads(res_prompt.stdout)["harness_specific_checks"]
            if item["check"] == "nested_instruction_layers"
        ]
        self.assertEqual(len(prompt_checks), 1)
        self.assertIn("`.claude/CLAUDE.md`", prompt_checks[0]["detail"])
        self.assertIn("`packages/api/CLAUDE.md`", prompt_checks[0]["detail"])

        res_harness = self._run("--mode", "harness", "--format", "json")
        self.assertEqual(res_harness.returncode, 0, res_harness.stderr)
        harness_check_names = [
            item["check"] for item in json.loads(res_harness.stdout)["harness_specific_checks"]
        ]
        self.assertNotIn("nested_instruction_layers", harness_check_names)
        self.assertIn("partial_prefix_hook_coverage", harness_check_names)

    def test_partial_prefix_hook_coverage_hardening_comments_readonly_and_arrays(self) -> None:
        (self.root / "plugins").mkdir()
        # 1. Read-only event.system.length / .some() must NOT trigger
        (self.root / "plugins" / "readonly.ts").write_text(
            "export function setup(ctx: any) {\n"
            "  ctx.session.hook('context', (event: any) => {\n"
            "    if (event.system.length > 0 && event.system.some((s: string) => s.includes('x'))) return;\n"
            "  });\n"
            "}\n",
            encoding="utf-8",
        )
        # 2. Array-loop with all 3 hooks must NOT trigger (and URL string with // must stay intact)
        (self.root / "plugins" / "array_complete.ts").write_text(
            "const DOCS = 'https://example.com/docs';\n"
            "export function setup(ctx: any) {\n"
            "  for (const name of ['context', 'compaction', 'generate']) {\n"
            "    ctx.session.hook(name, (event: any) => { event.system.push(DOCS); });\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        # 3. Array-loop missing `generate` MUST trigger
        (self.root / "plugins" / "array_missing_generate.ts").write_text(
            "export function setup(ctx: any) {\n"
            "  for (const name of ['context', 'compaction']) {\n"
            "    ctx.session.hook(name, (event: any) => { event.system.unshift('prefix'); });\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        # 4. Commented-out compaction/generate hooks MUST still trigger
        (self.root / "plugins" / "commented_out.js").write_text(
            "export function setup(ctx) {\n"
            "  ctx.session.hook('context', (event) => { event.system = [...event.system, 'x']; });\n"
            "  // ctx.session.hook('compaction', (event) => { event.system.push('x'); });\n"
            "  /* ctx.session.hook('generate', (event) => { event.system.push('x'); }); */\n"
            "}\n",
            encoding="utf-8",
        )

        res = self._run("--mode", "harness", "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        partial_checks = {
            item["location"]: item
            for item in data["harness_specific_checks"]
            if item["check"] == "partial_prefix_hook_coverage"
        }

        self.assertNotIn("plugins/readonly.ts", partial_checks)
        self.assertNotIn("plugins/array_complete.ts", partial_checks)
        self.assertIn("plugins/array_missing_generate.ts", partial_checks)
        self.assertIn("generate", partial_checks["plugins/array_missing_generate.ts"]["detail"])
        self.assertNotIn("`compaction`", partial_checks["plugins/array_missing_generate.ts"]["detail"])

        self.assertIn("plugins/commented_out.js", partial_checks)
        self.assertIn("compaction", partial_checks["plugins/commented_out.js"]["detail"])
        self.assertIn("generate", partial_checks["plugins/commented_out.js"]["detail"])


if __name__ == "__main__":
    unittest.main()
