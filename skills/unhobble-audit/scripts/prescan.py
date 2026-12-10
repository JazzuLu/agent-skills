#!/usr/bin/env python3
"""Zero-dependency deterministic pre-scanner for cross-harness prompt & agent audits.

Supports instruction surfaces across all major agent harnesses:
- Claude Code (CLAUDE.md, CLAUDE.local.md, .claude/{rules,skills,agents,commands})
- Codex / OpenAI (AGENTS.md, AGENTS.override.md, .agents/skills, .codex/skills)
- Antigravity / Gemini CLI (GEMINI.md, .gemini/{rules,skills})
- Cursor (.cursorrules, .cursor/rules/*.mdc)
- Windsurf (.windsurfrules, .windsurf/rules/*.md)
- Cline / Roo (.clinerules, .roorules, .clinerules/*.md)
- GitHub Copilot (.github/copilot-instructions.md, .github/instructions/*.instructions.md)
- OpenCode / Pi / Custom harnesses (scenes/*.md, prompts/*, rules/*, skills/*/SKILL.md)

Security guarantees:
- Read-only; never executes repository code or git hooks.
- Never follows symbolic links.
- Automatically skips secrets, credentials, .env files, agent settings, and MCP configs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".next",
    ".cache",
    ".tox",
    "vendor",
}

SENSITIVE_FILE_RE = re.compile(
    r"(^|/)"
    r"(\.env(\..+)?|.*\.env|\.mcp\.json|\.credentials\.json.*|"
    r"settings(\.local)?\.json|.*\.pem|.*\.key|.*\.p12|.*\.pfx|"
    r"id_rsa.*|id_ed25519.*|id_ecdsa.*|secrets?\.(json|ya?ml|toml))",
    re.IGNORECASE,
)

HARNESS_SURFACE_MATCHERS: list[tuple[str, re.Pattern[str]]] = [
    (
        "claude-code",
        re.compile(
            r"(^|/)(CLAUDE(\.local)?\.md)$|(^|/)\.claude/(rules|skills|agents|commands|output-styles)/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "codex-agents",
        re.compile(
            r"(^|/)(AGENTS(\.local|\.override)?\.md)$|(^|/)(\.agents|\.codex)/skills/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "antigravity-gemini",
        re.compile(
            r"(^|/)GEMINI(\.local)?\.md$|(^|/)\.gemini/(rules|skills)/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "cursor",
        re.compile(r"(^|/)\.cursorrules$|(^|/)\.cursor/rules/.*\.(mdc|md|txt)$", re.IGNORECASE),
    ),
    (
        "windsurf",
        re.compile(r"(^|/)\.windsurfrules$|(^|/)\.windsurf/rules/.*\.(md|txt)$", re.IGNORECASE),
    ),
    (
        "cline-roo",
        re.compile(r"(^|/)(\.clinerules|\.roorules)$|(^|/)(\.clinerules|\.roorules)/.*\.(md|txt)$", re.IGNORECASE),
    ),
    (
        "copilot",
        re.compile(
            r"(^|/)\.github/(copilot-instructions\.md|instructions/.*\.instructions\.md)$",
            re.IGNORECASE,
        ),
    ),
    (
        "generic-skills-prompts",
        re.compile(
            r"(^|/)SKILL\.md$|(^|/)(rules|prompts|scenes|skills|agents|commands)/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
]

CODE_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".rb"}

TEST_FILE_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec)/|(\.|_)(test|spec)\.[a-z]+$|^test_.*\.py$",
    re.IGNORECASE,
)

# Relative markdown link or backtick-quoted local file path with an extension
LOCAL_PATH_REF_RE = re.compile(
    r"`([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+\.(?:md|py|ts|tsx|js|mjs|cjs|sh|json|ya?ml|toml))`"
)

PROMPT_SIGNALS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "pressure_caps",
        "P1 · High-pressure ALL-CAPS emphasis (risks over-triggering on frontier models)",
        re.compile(r"\b(MUST|NEVER|ALWAYS|CRITICAL|IMPORTANT)\b"),
    ),
    (
        "pressure_zh",
        "P1 · High-pressure Chinese emphasis (check whether a concrete reason/boundary is attached)",
        re.compile(r"(严禁|绝不|必须严格|绝对不能|务必反复|极其重要)"),
    ),
    (
        "hedge_on_requirement",
        "P1 · Soft hedge ('try to' / 'if possible') that frontier models read literally as optional",
        re.compile(r"\b(try to|if possible|ideally|when possible)\b", re.IGNORECASE),
    ),
    (
        "verification_ritual",
        "P2 · Generic verification ritual (may duplicate native self-checking on frontier models)",
        re.compile(
            r"\b(double[- ]check your work|re-?verify before|verify (twice|again)|"
            r"be extra (careful|cautious)|do not be lazy|be thorough)\b|"
            r"(再检查一遍|反复核对|务必仔细检查|千万不要偷懒)",
            re.IGNORECASE,
        ),
    ),
    (
        "reasoning_scaffold",
        "P3 · Dated reasoning scaffold (redundant or risky on native-thinking models)",
        re.compile(
            r"(<(scratchpad|thinking|brainstorm)>|"
            r"\bthink step[- ]by[- ]step\b|"
            r"\bshow (all of )?your (reasoning|thinking|work)\b|"
            r"\bwrite (out|down) your (reasoning|thinking)\b|"
            r"\buse the think tool\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "numbered_choreography",
        "P4 · Rigid step choreography header (keep only when order is genuinely fragile)",
        re.compile(r"(^|\s)(STEP\s+[0-9]+|第[一二三四五六七八九十0-9]+步)[:：.\s]"),
    ),
    (
        "delegation_mandate",
        "P4/H2 · Standing delegation mandate (may force expensive sub-agent hops on small tasks)",
        re.compile(
            r"\b(always (delegate|use a sub-?agent|spawn)|fan out by default|"
            r"(orchestrator|lead|coordinator) (never|must not|does not) (write|edit|code))\b|"
            r"(一律派给子|所有.*都必须交给子)",
            re.IGNORECASE,
        ),
    ),
    (
        "cadence_or_cap",
        "P4 · Output-shaping choreography (fixed update cadence, suppressors, or numeric word caps)",
        re.compile(
            r"\b(every [0-9]+ (tool calls|turns|messages)|"
            r"hold all findings|don'?t narrate|no interim updates|"
            r"never use (bullets|headers|bold)|at most [0-9]+ (words|sentences))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "dated_model_fossil",
        "P5 · Retired or pinned model reference in instruction text",
        re.compile(
            r"\b(claude-(2|3|instant)|claude-(opus|sonnet)-4(-(0|1|2025))?|"
            r"claude-sonnet-4-5|gpt-3\.5|gpt-4-turbo|o1-preview|gemini-1\.5)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "migration_relative_phrasing",
        "P5 · Diff-like phrasing ('no longer', 'now works differently') referencing a prompt the model never saw",
        re.compile(r"\b(now works differently|no longer (needed|required|supported)|instead of the old)\b", re.IGNORECASE),
    ),
    (
        "blanket_approval",
        "P2/P5 · Broad ask-first / approval phrase (narrow to specific irreversible/external actions)",
        re.compile(
            r"\b(ask (me |the user )?(first|before) any|"
            r"wait for (my |explicit )?(approval|confirmation) before (any|all))\b|"
            r"(任何改动.*先问|每次.*先征得同意)",
            re.IGNORECASE,
        ),
    ),
    (
        "fake_limit_hint",
        "P5/H3 · Stated time/token scarcity in prose (verify it reflects an actual enforced limit)",
        re.compile(
            r"\b(you (only )?have [0-9]+ (seconds?|minutes?|tokens?)|"
            r"running (out of|low on) (time|context|tokens)|"
            r"tokens are limited)\b",
            re.IGNORECASE,
        ),
    ),
]

HARNESS_SIGNALS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "step_or_turn_cap",
        "H6 · Hard-coded turn/step/iteration cap (measure on current target model; never delete blind)",
        re.compile(r"\b(max_turns|max_steps|max_iterations|MAX_TURNS|MAX_STEPS|MAX_ROUNDS)\b"),
    ),
    (
        "forced_tool_choice",
        "H3 · Forced tool_choice or JSON-via-tool extraction (check target API support / retry cost)",
        re.compile(r"tool_choice\s*[:=]\s*[\{\"']?(any|required|tool)", re.IGNORECASE),
    ),
    (
        "thinking_fossil",
        "H3 · Legacy thinking config (budget_tokens or disabled thinking may error on newer models)",
        re.compile(r"\b(budget_tokens|\"disabled\"|'disabled')\b"),
    ),
    (
        "history_mutation",
        "H4 · In-place history slicing or mutation (breaks prompt cache & preserved thinking blocks)",
        re.compile(r"(messages\.splice\(|messages\[-[0-9]+:\]|keep_last|history\.pop\()"),
    ),
    (
        "countdown_injection",
        "H3 · Remaining token/context countdown rendered into messages (triggers premature wrap-up)",
        re.compile(r"(tokens?[_ ]?(left|remaining)|context[_ ]?(left|remaining)|budget[_ ]?remaining)", re.IGNORECASE),
    ),
    (
        "read_before_edit_gate",
        "H1 · Read-before-edit precondition gate (distinguish from staleness check before removing)",
        re.compile(r"\b(readBefore|hasBeenRead|read_before_edit|must_read_first)\b", re.IGNORECASE),
    ),
    (
        "cache_hostile_dynamic",
        "H4 · Dynamic timestamp/UUID potentially interpolated into system prompt prefix",
        re.compile(r"(system_prompt|SYSTEM_PROMPT).*(datetime\.now|Date\.now|uuid4|randomUUID|strftime)"),
    ),
    (
        "fire_then_poll",
        "H3 · Sleep/poll loop inside harness code (consider wait/completion path instead)",
        re.compile(r"\b(time\.sleep|asyncio\.sleep|setInterval)\b"),
    ),
    (
        "non_idempotent_append",
        "H4 · Append-mode file write in harness/hook code (verify safe on session resume/compaction)",
        re.compile(r"(open\([^)]*[\"']a[\"']|appendFile|>>\s)"),
    ),
]


def is_sensitive(rel_posix: str) -> bool:
    return bool(SENSITIVE_FILE_RE.search(rel_posix))


def detect_harness(rel_posix: str) -> str | None:
    for harness, pattern in HARNESS_SURFACE_MATCHERS:
        if pattern.search(rel_posix):
            return harness
    return None


def is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def check_stale_local_paths(root: Path, rel_file: str, lines: list[str], max_hits: int = 20) -> list[dict[str, str]]:
    """Static check for backtick-referenced relative paths that no longer exist in repo."""
    stale: list[dict[str, str]] = []
    file_dir = (root / rel_file).parent
    for lineno, line in enumerate(lines, start=1):
        for m in LOCAL_PATH_REF_RE.finditer(line):
            ref = m.group(1)
            if ref.startswith(("http", "/")) or "*" in ref or "<" in ref or ".." in ref or ref.startswith("path/to/"):
                continue
            # Check relative to repo root or relative to the file's directory
            cand_root = root / ref
            cand_local = file_dir / ref
            if not cand_root.exists() and not cand_local.exists():
                stale.append({"location": f"{rel_file}:{lineno}", "ref": ref})
                if len(stale) >= max_hits:
                    return stale
    return stale


def scan_repo(
    root: Path,
    mode: str,
    max_file_bytes: int = 512_000,
    max_hits_per_pattern: int = 30,
    include_tests: bool = False,
) -> dict[str, Any]:
    root = root.resolve()
    prompt_files: list[dict[str, Any]] = []
    harnesses_detected: set[str] = set()
    code_files: list[str] = []
    excluded_sensitive: list[str] = []
    skipped_symlinks: list[str] = []
    skipped_large_or_bin: list[str] = []
    stale_path_candidates: list[dict[str, str]] = []

    prompt_findings: dict[str, dict[str, Any]] = {
        key: {"description": desc, "count": 0, "hits": []}
        for key, desc, _ in PROMPT_SIGNALS
    }
    harness_findings: dict[str, dict[str, Any]] = {
        key: {"description": desc, "count": 0, "hits": []}
        for key, desc, _ in HARNESS_SIGNALS
    }

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            full_d = cur_dir / d
            rel_d = full_d.relative_to(root).as_posix()
            if d in SKIP_DIRS:
                continue
            if full_d.is_symlink():
                skipped_symlinks.append(rel_d)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = cur_dir / fname
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                skipped_symlinks.append(rel)
                continue
            if is_sensitive(rel):
                excluded_sensitive.append(rel)
                continue

            harness_kind = detect_harness(rel)
            is_prompt = harness_kind is not None
            is_code = fpath.suffix.lower() in CODE_EXTS and (include_tests or not TEST_FILE_RE.search(rel))

            if mode == "prompt" and not is_prompt:
                continue
            if mode == "harness" and not is_code:
                continue
            if not is_prompt and not is_code:
                continue

            try:
                size = fpath.stat().st_size
                if size > max_file_bytes:
                    skipped_large_or_bin.append(f"{rel} ({size}B)")
                    continue
                raw = fpath.read_bytes()
                if is_binary_bytes(raw[:4096]):
                    skipped_large_or_bin.append(f"{rel} (binary)")
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue

            lines = text.splitlines()
            if is_prompt and harness_kind is not None:
                harnesses_detected.add(harness_kind)
                prompt_files.append(
                    {
                        "path": rel,
                        "harness": harness_kind,
                        "lines": len(lines),
                        "chars": len(text),
                        "approx_tokens": max(1, len(text) // 4),
                    }
                )
            if is_code:
                code_files.append(rel)

            if is_prompt and mode in ("prompt", "full"):
                if len(stale_path_candidates) < 25:
                    stale_path_candidates.extend(
                        check_stale_local_paths(root, rel, lines, max_hits=25 - len(stale_path_candidates))
                    )
                for lineno, line in enumerate(lines, start=1):
                    for key, _, regex in PROMPT_SIGNALS:
                        matches = list(regex.finditer(line))
                        if matches:
                            bucket = prompt_findings[key]
                            bucket["count"] += len(matches)
                            if len(bucket["hits"]) < max_hits_per_pattern:
                                bucket["hits"].append(
                                    {
                                        "location": f"{rel}:{lineno}",
                                        "snippet": line.strip()[:160],
                                    }
                                )

            if is_code and mode in ("harness", "full"):
                for lineno, line in enumerate(lines, start=1):
                    for key, _, regex in HARNESS_SIGNALS:
                        matches = list(regex.finditer(line))
                        if matches:
                            bucket = harness_findings[key]
                            bucket["count"] += len(matches)
                            if len(bucket["hits"]) < max_hits_per_pattern:
                                bucket["hits"].append(
                                    {
                                        "location": f"{rel}:{lineno}",
                                        "snippet": line.strip()[:160],
                                    }
                                )

    total_prompt_tokens = sum(f["approx_tokens"] for f in prompt_files)
    return {
        "root": str(root),
        "mode": mode,
        "inventory": {
            "harnesses_detected": sorted(harnesses_detected),
            "prompt_files_count": len(prompt_files),
            "prompt_approx_tokens_total": total_prompt_tokens,
            "prompt_files": sorted(prompt_files, key=lambda x: x["chars"], reverse=True),
            "code_files_count": len(code_files),
        },
        "exclusions": {
            "sensitive_files_skipped": excluded_sensitive,
            "symlinks_skipped": skipped_symlinks,
            "large_or_binary_skipped": skipped_large_or_bin,
            "notice": (
                "Sensitive files (.env, credentials, private keys, agent settings, MCP configs) "
                "and symbolic links were never opened or audited."
            ),
        },
        "stale_path_candidates": stale_path_candidates,
        "prompt_signals": {k: v for k, v in prompt_findings.items() if v["count"] > 0},
        "harness_signals": {k: v for k, v in harness_findings.items() if v["count"] > 0},
    }


def render_markdown(report: dict[str, Any]) -> str:
    inv = report["inventory"]
    harnesses = ", ".join(inv["harnesses_detected"]) if inv["harnesses_detected"] else "none detected"
    out: list[str] = [
        f"# Unhobble Pre-Scan Summary (`{report['mode']}`)",
        "",
        f"- **Root**: `{report['root']}`",
        f"- **Detected harness surfaces**: {harnesses}",
        f"- **Prompt surface**: {inv['prompt_files_count']} files (~{inv['prompt_approx_tokens_total']:,} approx tokens)",
        f"- **Code surface**: {inv['code_files_count']} files",
        f"- **Security exclusion**: {report['exclusions']['notice']}",
        "",
    ]

    if inv["prompt_files"]:
        out.append("## Largest Prompt / Instruction Files")
        out.append("| File | Harness | Lines | Approx Tokens |")
        out.append("| --- | --- | ---: | ---: |")
        for item in inv["prompt_files"][:15]:
            out.append(f"| `{item['path']}` | `{item['harness']}` | {item['lines']} | {item['approx_tokens']:,} |")
        out.append("")

    if report["stale_path_candidates"]:
        out.append("## Potentially Stale Local Path References (Verify Before Flagging)")
        for item in report["stale_path_candidates"][:15]:
            out.append(f"- `{item['location']}` -> `{item['ref']}` (not found on disk; ignore if generated/ignored)")
        out.append("")

    for section_title, key in [
        ("## Prompt Anti-Pattern Signals (Pre-Scan Candidates)", "prompt_signals"),
        ("## Harness Code Signals (Pre-Scan Candidates)", "harness_signals"),
    ]:
        signals = report[key]
        out.append(section_title)
        if not signals:
            out.append("- None matched deterministic pre-scan regexes.")
            out.append("")
            continue
        for sig_name, data in sorted(signals.items(), key=lambda kv: kv[1]["count"], reverse=True):
            out.append(f"### `{sig_name}` — {data['count']} match(es)")
            out.append(f"> {data['description']}")
            for hit in data["hits"][:10]:
                snippet = hit["snippet"].replace("|", "\\|")
                out.append(f"- `{hit['location']}`: `{snippet}`")
            if data["count"] > len(data["hits"][:10]):
                out.append(f"- *(showing first 10 of {data['count']} matches; run `--format json` for more)*")
            out.append("")

    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic zero-token pre-scanner for cross-harness prompt & agent audits."
    )
    parser.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current directory)")
    parser.add_argument(
        "--mode",
        choices=["prompt", "harness", "full"],
        default="full",
        help="Surface to scan: prompt, harness, or full (default: full)",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="Include test files when scanning harness code signals",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists() or not target.is_dir():
        print(f"Error: directory not found: {target}", file=sys.stderr)
        return 2
    if target.is_symlink():
        print(f"Error: refusing to scan symlink root directly: {target} (pass resolved path)", file=sys.stderr)
        return 2

    report = scan_repo(target, mode=args.mode, include_tests=args.include_tests)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
