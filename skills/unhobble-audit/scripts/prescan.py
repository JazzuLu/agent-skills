#!/usr/bin/env python3
"""Zero-dependency deterministic pre-scanner for cross-harness prompt & agent audits.

Supports instruction surfaces across mainstream AI coding agent harnesses:
- Claude Code (CLAUDE.md, CLAUDE.local.md, .claude/{rules,skills,agents,commands,output-styles})
- Codex CLI (AGENTS.md, AGENTS.override.md, .agents/skills, .codex/skills)
- Antigravity / Gemini CLI (GEMINI.md, .gemini/{rules,skills,agents,commands})
- Cursor (.cursorrules, .cursor/rules/*.{mdc,md}, .cursor/{skills,commands})
- Windsurf (.windsurfrules, .windsurf/{rules,workflows,skills})
- Cline / Roo Code / Kilo (.clinerules, .roorules, .roo/rules*, .roomodes, .kilocode/rules)
- GitHub Copilot (.github/copilot-instructions.md, .github/instructions/*.instructions.md, prompts/agents)
- OpenCode / Pi (.opencode/**/*.md, .pi/{skills,prompts,agents})
- Kiro / Amazon Q (.kiro/steering/*.md, .amazonq/rules/*.md)
- Continue (.continue/rules/*.md)
- Aider (CONVENTIONS.md, .aider.conf.yml with secret-line redaction)
- Trae (.trae/rules/*.md)
- JetBrains Junie (.junie/guidelines.md)
- Zed (.rules)
- OpenHands (.openhands/microagents/*.md)
- Generic / custom harnesses (SKILL.md, scenes/*.md, prompts/*, rules/*, agents/*, commands/*)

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
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".next",
    ".cache",
    ".tox",
    "vendor",
    "coverage",
}

SENSITIVE_FILE_RE = re.compile(
    r"(^|/)"
    r"("
    r"\.env(\..+)?|[^/]+\.env|"
    r"\.claude\.json(\..+)?|"
    r"\.mcp(\.[^/]+)?\.json|"
    r"(\.credentials(\.[^/]+)?|credentials(\.(json|ya?ml|toml|ini|conf|cfg|env|txt|properties|plist|xml|db|sqlite3?|bak))?)|"
    r"settings(\.[^/]+)?\.json|"
    r"auth\.json|"
    r"opencode\.jsonc?(\.[^/]+)?|"
    r"antigravity-accounts\.json[^/]*|"
    r"service\.json|cli\.json|"
    r"\.opencode/[^/]+\.jsonc?|"
    r"\.npmrc|\.pypirc|\.netrc|_netrc|\.git-credentials|"
    r"kubeconfig(\.(json|ya?ml|conf|cfg|txt))?|\.kube/config|"
    r"\.aws/credentials|\.docker/config\.json|"
    r"id_(rsa|ed25519|ecdsa|dsa)(\.[^/]+)?|"
    r"[^/]+\.(pem|key|p8|p12|pfx|jks|keystore)"
    r")$",
    re.IGNORECASE,
)

HARNESS_CONFIG_ROOT_NAMES = {
    "opencode",
    ".opencode",
    ".agents",
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".windsurf",
    ".pi",
}

OPENCODE_DIRECT_DIR_RE = re.compile(
    r"^(commands|skills|agents|prompts)/.*\.(md|txt)$",
    re.IGNORECASE,
)

SELF_INSTALLED_SKILL_RE = re.compile(
    r"(^|/)\.(agents|opencode|claude|codex|gemini|cursor|windsurf|pi)/skills/unhobble-audit$",
    re.IGNORECASE,
)

# Extensions or extensionless files where *secret* / *token* basenames are treated as secrets
# (avoids over-excluding code like token_counting.py or docs like token_budget.md).
SECRET_TOKEN_EXT_RE = re.compile(
    r"\.(json|ya?ml|toml|ini|conf|cfg|env|txt|properties|plist|xml|db|sqlite3?)$",
    re.IGNORECASE,
)
NON_SENSITIVE_TOKEN_NAME_RE = re.compile(
    r"(tokenizer|design[-_.]?tokens|token[-_.]?(count|budget|limit|schema|map|types?))",
    re.IGNORECASE,
)

# Order matters: specific harnesses MUST precede generic-skills-prompts.
HARNESS_SURFACE_MATCHERS: list[tuple[str, re.Pattern[str]]] = [
    (
        "claude-code",
        re.compile(
            r"(^|/)CLAUDE(\.local)?\.md$|(^|/)\.claude/(rules|skills|agents|commands|output-styles)/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "codex-agents",
        re.compile(
            r"(^|/)AGENTS(\.local|\.override)?\.md$|(^|/)(\.agents|\.codex)/skills/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "antigravity-gemini",
        re.compile(
            r"(^|/)GEMINI(\.local)?\.md$|(^|/)\.gemini/(rules|skills|agents|commands)/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "cursor",
        re.compile(
            r"(^|/)\.cursorrules$|(^|/)\.cursor/(rules|skills|commands)/.*\.(mdc|md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "windsurf",
        re.compile(
            r"(^|/)\.windsurfrules$|(^|/)\.windsurf/(rules|workflows|skills)/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "cline-roo",
        re.compile(
            r"(^|/)(\.clinerules|\.roorules|\.roomodes|\.kilocoderules)$|"
            r"(^|/)(\.clinerules|\.roorules|\.roo/rules(-[^/]+)?|\.kilocode/rules)/.*\.(md|mdc|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "copilot",
        re.compile(
            r"(^|/)\.github/(copilot-instructions\.md|instructions/.*\.instructions\.md|"
            r"prompts/.*\.prompt\.md|agents/.*\.agent\.md)$",
            re.IGNORECASE,
        ),
    ),
    (
        "opencode-pi",
        re.compile(
            r"(^|/)\.opencode/.*\.(md|txt)$|(^|/)\.pi/(skills|prompts|agents)/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "kiro-amazonq",
        re.compile(
            r"(^|/)\.kiro/steering/.*\.(md|txt)$|(^|/)\.amazonq/rules/.*\.(md|txt)$",
            re.IGNORECASE,
        ),
    ),
    (
        "continue",
        re.compile(r"(^|/)\.continue/rules/.*\.(md|mdc|txt)$", re.IGNORECASE),
    ),
    (
        "aider",
        re.compile(r"(^|/)CONVENTIONS\.md$|(^|/)\.aider\.conf\.yml$", re.IGNORECASE),
    ),
    (
        "trae",
        re.compile(r"(^|/)\.trae/rules/.*\.(md|txt)$", re.IGNORECASE),
    ),
    (
        "junie",
        re.compile(r"(^|/)\.junie/(guidelines\.md|rules/.*\.(md|txt))$", re.IGNORECASE),
    ),
    (
        "zed",
        re.compile(r"(^|/)\.rules$", re.IGNORECASE),
    ),
    (
        "openhands",
        re.compile(r"(^|/)\.openhands/microagents/.*\.(md|txt)$", re.IGNORECASE),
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

KNOWN_LOCAL_EXT_RE = re.compile(
    r"\.(md|mdc|py|ts|tsx|js|mjs|cjs|sh|json|ya?ml|toml|txt)$",
    re.IGNORECASE,
)
BACKTICK_PATH_RE = re.compile(r"`([^`\s]+)`")
MARKDOWN_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")

AIDER_SECRET_LINE_RE = re.compile(r"\b(api[-_]?key|token|secret|password|auth)\b", re.IGNORECASE)
CLAUDE_IMPORT_RE = re.compile(r"(?:^|[\s`])@([A-Za-z0-9._~/-]+)")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")

PLUGIN_HOOK_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
JS_STRING_OR_COMMENT_RE = re.compile(
    r"""
    "(?:\\.|[^"\\\n])*"
    | '(?:\\.|[^'\\\n])*'
    | `(?:\\.|[^`\\])*`
    | /\*[\s\S]*?\*/
    | //[^\n]*
    """,
    re.VERBOSE,
)
PLUGIN_CONTEXT_HOOK_RE = re.compile(r"""\bsession\.hook\(\s*['"`]context['"`]""")
PLUGIN_COMPACTION_HOOK_RE = re.compile(r"""\bsession\.hook\(\s*['"`]compaction['"`]""")
PLUGIN_GENERATE_HOOK_RE = re.compile(r"""\bsession\.hook\(\s*['"`]generate['"`]""")
PLUGIN_VAR_HOOK_RE = re.compile(r"""\bsession\.hook\(\s*[A-Za-z_$][A-Za-z0-9_$]*\s*[,)]""")
PLUGIN_HOOK_ARRAY_RE = re.compile(r"""\[([^\[\]]*['"`]context['"`][^\[\]]*)\]""")
PLUGIN_SYSTEM_MUTATION_RE = re.compile(
    r"""\b(?:event\.|input\.)?system\.(?:push|unshift|splice)\s*\(|\b(?:event|input)\.system\s*=(?!=)|\bsystem_prompt\s*\+=|\bSYSTEM_PROMPT\s*\+="""
)

NESTED_INSTRUCTION_FAMILIES: dict[str, tuple[str, str]] = {
    "claude.md": ("CLAUDE.md", "claude-code"),
    "agents.md": ("AGENTS.md", "codex-agents"),
    "gemini.md": ("GEMINI.md", "antigravity-gemini"),
}
NESTED_ROOT_METADATA_DIRS: dict[str, set[str]] = {
    "claude.md": {".claude"},
    "agents.md": {".agents", ".codex"},
    "gemini.md": {".gemini"},
}

ROOT_INSTRUCTION_FILES: dict[str, str] = {
    "CLAUDE.md": "claude-code",
    "AGENTS.md": "codex-agents",
    "GEMINI.md": "antigravity-gemini",
    ".cursorrules": "cursor",
    ".windsurfrules": "windsurf",
    ".clinerules": "cline-roo",
    ".roorules": "cline-roo",
    ".kilocoderules": "cline-roo",
    ".github/copilot-instructions.md": "copilot",
    "CONVENTIONS.md": "aider",
    ".junie/guidelines.md": "junie",
    ".rules": "zed",
}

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
        "P1 · Generic verification ritual (may duplicate native self-checking on frontier models)",
        re.compile(
            r"\b(double[- ]check your work|re-?verify before|verify (twice|again)|"
            r"be extra (careful|cautious)|do not be lazy|be thorough)\b|"
            r"(再检查一遍|反复核对|务必仔细检查|千万不要偷懒)",
            re.IGNORECASE,
        ),
    ),
    (
        "reasoning_scaffold",
        "P1 · Dated reasoning scaffold (redundant or risky on native-thinking models)",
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
        "P1 · Rigid step choreography header (keep only when order is genuinely fragile)",
        re.compile(r"(^|\s)(STEP\s+[0-9]+|第[一二三四五六七八九十0-9]+步)[:：.\s]"),
    ),
    (
        "delegation_mandate",
        "P1/H2 · Standing delegation mandate (may force expensive sub-agent hops on small tasks)",
        re.compile(
            r"\b(always (delegate|use a sub-?agent|spawn)|fan out by default|"
            r"(orchestrator|lead|coordinator) (never|must not|does not) (write|edit|code))\b|"
            r"(一律派给子|所有.*都必须交给子)",
            re.IGNORECASE,
        ),
    ),
    (
        "cadence_or_cap",
        "P1 · Output-shaping choreography (fixed update cadence, suppressors, or numeric word caps)",
        re.compile(
            r"\b(every [0-9]+ (tool calls|turns|messages)|"
            r"hold all findings|don'?t narrate|no interim updates|"
            r"never use (bullets|headers|bold)|at most [0-9]+ (words|sentences))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "dated_model_fossil",
        "P1 · Retired or pinned model reference in instruction text",
        re.compile(
            r"\b(claude-(2|3|instant)|claude-(opus|sonnet)-4(-(0|1|5|2025))?|"
            r"gpt-3\.5|gpt-4-turbo|o1-preview|gemini-1\.5)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "migration_relative_phrasing",
        "P1 · Diff-like phrasing ('no longer', 'now works differently') referencing a prompt the model never saw",
        re.compile(r"\b(now works differently|no longer (needed|required|supported)|instead of the old)\b", re.IGNORECASE),
    ),
    (
        "blanket_approval",
        "P2 · Broad ask-first / approval phrase (narrow to specific irreversible/external actions)",
        re.compile(
            r"\b(ask (me |the user )?(first|before) any|"
            r"wait for (my |explicit )?(approval|confirmation) before (any|all))\b|"
            r"(任何改动.*先问|每次.*先征得同意)",
            re.IGNORECASE,
        ),
    ),
    (
        "fake_limit_hint",
        "P1/H3 · Stated time/token scarcity in prose (verify it reflects an actual enforced limit)",
        re.compile(
            r"\b(you (only )?have [0-9]+ (seconds?|minutes?|tokens?)|"
            r"running (out of|low on) (time|context|tokens)|"
            r"tokens are limited)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "blanket_writing_style",
        "P1 · Blanket writing-style mandate that sacrifices grammar/verbosity norms (caveman / drop articles / STE-100 / controlled English / bare 'be concise')",
        re.compile(
            r"\b(caveman|drop (all )?(the )?articles|omit( the)? articles|"
            r"STE[- ]?100|controlled (technical )?english|be concise)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "bare_number_only",
        "P1 · Bare number-only / answer-directly short-circuit line (drops all context from the reply)",
        re.compile(
            r"\b(only the number|the number only|number only|just the number|"
            r"answer directly|respond directly)\b",
            re.IGNORECASE,
        ),
    ),
]

HARNESS_SIGNALS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "step_or_turn_cap",
        "H3 · Hard-coded turn/step/iteration cap (measure on current target model; never delete blind)",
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
    (
        "dynamic_system_mutation",
        "H4 · Dynamic or mid-session system prompt mutation (e.g. event.system.push / system_prompt +=) can invalidate prompt KV cache",
        re.compile(r"(?:\bevent\.system\.push\(|\bsystem\.push\(|\bsystem_prompt\s*\+=|\bSYSTEM_PROMPT\s*\+=)"),
    ),
    (
        "non_json_schema_keywords",
        "H3 · Non-JSON-Schema extension keywords in tool/schema builders (nullable / x-* keys / json_schema_extra / .meta()) may not validate across providers",
        re.compile(r"[\"']nullable[\"']\s*:|[\"']x-[A-Za-z0-9_-]+[\"']\s*:|json_schema_extra|\.meta\("),
    ),
    (
        "thinking_delta_timer",
        "H3 · thinking_delta consumed in stream/progress handling (thinking-text deltas may not survive provider/model changes)",
        re.compile(r"\bthinking[_-]?delta\b", re.IGNORECASE),
    ),
    (
        "server_client_tool_mix",
        "H3 · Mixed server-side/client-side tool declarations (server_tool_use / mcp_tool_use) — verify target model/API support",
        re.compile(r"\b(server[_-]?tool[_-]?use|mcp[_-]?tool[_-]?use)\b", re.IGNORECASE),
    ),
    (
        "aggressive_context_edit",
        "H3 · Aggressive context editing (e.g. clear_tool_uses) can break tool-use correlation, replay, and prompt cache",
        re.compile(r"\bclear[_-]?tool[_-]?uses\b", re.IGNORECASE),
    ),
    (
        "schema_enforcement_stop",
        "H3 · Schema-enforcement stop path (schema_enforcement_failed / output_config) — verify graceful fallback instead of hard stop",
        re.compile(r"\b(schema[_-]?enforcement[_-]?failed|output[_-]?config)\b", re.IGNORECASE),
    ),
]


def is_sensitive(rel_posix: str) -> bool:
    rel_norm = rel_posix.replace("\\", "/")
    if SENSITIVE_FILE_RE.search(rel_norm):
        return True
    basename = rel_norm.rsplit("/", 1)[-1]
    lower = basename.lower()
    is_config_or_extensionless = bool(SECRET_TOKEN_EXT_RE.search(basename)) or "." not in basename.lstrip(".")
    if is_config_or_extensionless:
        if "secret" in lower:
            return True
        if "token" in lower and not NON_SENSITIVE_TOKEN_NAME_RE.search(basename):
            return True
    return False


def detect_harness(rel_posix: str, root_name: str = "") -> str | None:
    rel_norm = rel_posix.replace("\\", "/")
    is_opencode_root = root_name.lower() in ("opencode", ".opencode")
    for harness, pattern in HARNESS_SURFACE_MATCHERS:
        if harness == "generic-skills-prompts" and is_opencode_root:
            if OPENCODE_DIRECT_DIR_RE.search(rel_norm):
                return "opencode-pi"
        if pattern.search(rel_norm):
            return harness
    return None


def is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def decode_text_safe(raw: bytes) -> tuple[str, bool]:
    """Decode bytes as UTF-8; return (text, is_binary)."""
    if is_binary_bytes(raw[:4096]):
        return "", True
    text = raw.decode("utf-8", errors="replace")
    if text and (text.count("\ufffd") / len(text)) > 0.25:
        return "", True
    return text, False


def parse_yaml_frontmatter(lines: list[str]) -> dict[str, str]:
    """Minimal zero-dep YAML frontmatter key/value parser for rule files."""
    if not lines:
        return {}
    first = lines[0].lstrip("\ufeff").strip()
    if first != "---":
        return {}
    meta: dict[str, str] = {}
    for line in lines[1:60]:
        stripped = line.strip()
        if stripped == "---":
            return meta
        if not stripped or stripped.startswith("#"):
            continue
        if ":" in stripped and not line.startswith((" ", "\t", "-")):
            k, v = stripped.split(":", 1)
            val = v.strip()
            if val and val[0] not in ("'", '"') and "#" in val:
                val = val.split("#", 1)[0].strip()
            meta[k.strip().lower()] = val.strip("'\"")
    return {}


def _clean_candidate_ref(raw_ref: str, require_path_shape: bool) -> str | None:
    ref = raw_ref.strip().replace("\\", "/")
    if not ref:
        return None
    if WINDOWS_DRIVE_RE.match(ref):
        return None
    if ref.startswith(("http://", "https://", "mailto:", "tel:", "data:", "javascript:", "file://", "#", "/", "~")):
        return None
    ref = ref.split("#", 1)[0].split("?", 1)[0]
    if not ref:
        return None
    if any(ch in ref for ch in ("*", "<", ">", "{", "}", "$", "[", "]", "|", "\"", "'")):
        return None
    if "..." in ref:
        return None
    while ref.startswith("./"):
        ref = ref[2:]
    if not ref or ref == ".":
        return None
    parts = [p for p in ref.split("/") if p]
    if ".." in parts:
        return None
    if ref.startswith(("path/to/", "your-", "your_", "example/")):
        return None
    if require_path_shape:
        if "/" not in ref and not KNOWN_LOCAL_EXT_RE.search(ref):
            return None
    else:
        if "/" not in ref or not KNOWN_LOCAL_EXT_RE.search(ref):
            return None
    return ref


def _iter_non_fenced_lines(lines: list[str]):
    """Yield (1-based lineno, line) skipping fenced Markdown code blocks."""
    fence_char: str | None = None
    fence_len = 0
    for lineno, line in enumerate(lines, start=1):
        m = FENCE_RE.match(line)
        if m:
            marker = m.group(1)
            ch, length = marker[0], len(marker)
            if fence_char is None:
                fence_char, fence_len = ch, length
                continue
            if ch == fence_char and length >= fence_len and line.strip() == marker:
                fence_char, fence_len = None, 0
                continue
        if fence_char is not None:
            continue
        yield lineno, line


def _find_skill_root(root: Path, file_dir: Path) -> Path | None:
    """Return the nearest ancestor directory (up to root) containing SKILL.md."""
    cur = file_dir
    while True:
        skill_md = cur / "SKILL.md"
        if skill_md.is_file() and not skill_md.is_symlink():
            return cur
        if cur == root or cur.parent == cur:
            break
        cur = cur.parent
    return None


def check_stale_local_paths(root: Path, rel_file: str, lines: list[str], max_hits: int = 20) -> list[dict[str, str]]:
    """Static check for backtick local paths and Markdown relative links missing on disk."""
    stale: list[dict[str, str]] = []
    file_dir = (root / rel_file).parent
    skill_root = _find_skill_root(root, file_dir)
    for lineno, line in _iter_non_fenced_lines(lines):
        seen_on_line: set[str] = set()
        candidates: list[tuple[str, bool]] = [
            (m.group(1), True) for m in MARKDOWN_LINK_RE.finditer(line)
        ] + [
            (m.group(1), False) for m in BACKTICK_PATH_RE.finditer(line)
        ]
        for raw_ref, is_md_link in candidates:
            clean = _clean_candidate_ref(raw_ref, require_path_shape=is_md_link)
            if not clean or clean in seen_on_line or is_sensitive(clean):
                continue
            seen_on_line.add(clean)
            target = clean.rstrip("/")
            cand_root = root / target
            cand_local = file_dir / target
            cand_skill = (skill_root / target) if skill_root is not None else None
            if not cand_root.exists() and not cand_local.exists() and (cand_skill is None or not cand_skill.exists()):
                stale.append({"location": f"{rel_file}:{lineno}", "ref": clean})
                if len(stale) >= max_hits:
                    return stale
    return stale


def _check_aider_conf(root: Path, rel_file: str, lines: list[str]) -> list[dict[str, str]]:
    """Inspect .aider.conf.yml `read:` pointers while redacting/skipping secret lines."""
    checks: list[dict[str, str]] = []
    in_read_list = False
    for lineno, line in enumerate(lines, start=1):
        if AIDER_SECRET_LINE_RE.search(line):
            in_read_list = False
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^read\s*:", stripped, re.IGNORECASE):
            val = stripped.split(":", 1)[1].strip()
            if not val:
                in_read_list = True
                continue
            in_read_list = False
            targets = [v.strip().strip("'\"") for v in val.strip("[]").split(",") if v.strip()]
            for t in targets:
                clean = _clean_candidate_ref(t, require_path_shape=True)
                if clean and not (root / clean).exists():
                    checks.append(
                        {
                            "check": "aider_missing_read_ref",
                            "harness": "aider",
                            "severity": "high",
                            "location": f"{rel_file}:{lineno}",
                            "detail": f".aider.conf.yml `read` target `{clean}` does not exist on disk.",
                        }
                    )
        elif in_read_list and line.startswith((" ", "\t", "-")):
            item = stripped.lstrip("-").strip().strip("'\"")
            clean = _clean_candidate_ref(item, require_path_shape=True)
            if clean and not (root / clean).exists():
                checks.append(
                    {
                        "check": "aider_missing_read_ref",
                        "harness": "aider",
                        "severity": "high",
                        "location": f"{rel_file}:{lineno}",
                        "detail": f".aider.conf.yml `read` target `{clean}` does not exist on disk.",
                    }
                )
        elif not line.startswith((" ", "\t")):
            in_read_list = False
    return checks


def _strip_js_comments(text: str) -> str:
    """Strip JS/TS // and /* */ comments while preserving string/template literals."""
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith(("'", '"', "`")):
            return tok
        return " "

    return JS_STRING_OR_COMMENT_RE.sub(_repl, text)


def _analyze_plugin_hook_coverage(text: str) -> list[str]:
    """Return missing ('compaction'/'generate') hooks if a plugin mutates system in a context hook."""
    stripped = _strip_js_comments(text)
    if not PLUGIN_SYSTEM_MUTATION_RE.search(stripped):
        return []

    registered_hooks: set[str] = set()
    if PLUGIN_CONTEXT_HOOK_RE.search(stripped):
        registered_hooks.add("context")
    if PLUGIN_COMPACTION_HOOK_RE.search(stripped):
        registered_hooks.add("compaction")
    if PLUGIN_GENERATE_HOOK_RE.search(stripped):
        registered_hooks.add("generate")

    if PLUGIN_VAR_HOOK_RE.search(stripped):
        for match in PLUGIN_HOOK_ARRAY_RE.finditer(stripped):
            for name in re.findall(r"""['"`]([A-Za-z0-9_-]+)['"`]""", match.group(1)):
                registered_hooks.add(name)

    if "context" not in registered_hooks:
        return []
    return [hook for hook in ("compaction", "generate") if hook not in registered_hooks]


def run_harness_specific_checks(
    root: Path,
    prompt_records: list[dict[str, Any]],
    code_records: list[dict[str, Any]] | None = None,
    mode: str = "full",
) -> list[dict[str, str]]:
    """Deterministic per-harness checks (0-token) using parsed file metadata and structure."""
    checks: list[dict[str, str]] = []
    paths_set = {rec["path"] for rec in prompt_records}

    if mode in ("prompt", "full"):
        # Cursor checks
        cursor_rules_files = [
            rec for rec in prompt_records if re.match(r"(^|/)\.cursor/rules/.*\.(mdc|md)$", rec["path"], re.I)
        ]
        if ".cursorrules" in paths_set and cursor_rules_files:
            checks.append(
                {
                    "check": "cursor_legacy_coexistence",
                    "harness": "cursor",
                    "severity": "medium",
                    "location": ".cursorrules",
                    "detail": "Deprecated `.cursorrules` coexists with `.cursor/rules/`; migrate rules into `.cursor/rules/*.mdc` and retire `.cursorrules`.",
                }
            )
        for rec in cursor_rules_files:
            meta = rec["meta"]
            if meta.get("alwaysapply", "").lower() == "true":
                checks.append(
                    {
                        "check": "cursor_always_apply",
                        "harness": "cursor",
                        "severity": "medium",
                        "location": rec["path"],
                        "detail": "Cursor rule sets `alwaysApply: true` (loaded every turn); scope with `globs:` or `description:` unless truly repo-wide.",
                    }
                )

        # Windsurf checks
        windsurf_rules_files = [
            rec for rec in prompt_records if re.match(r"(^|/)\.windsurf/rules/.*\.md$", rec["path"], re.I)
        ]
        if ".windsurfrules" in paths_set and windsurf_rules_files:
            checks.append(
                {
                    "check": "windsurf_legacy_coexistence",
                    "harness": "windsurf",
                    "severity": "medium",
                    "location": ".windsurfrules",
                    "detail": "Deprecated `.windsurfrules` coexists with `.windsurf/rules/`; consolidate into `.windsurf/rules/*.md`.",
                }
            )
        for rec in windsurf_rules_files:
            meta = rec["meta"]
            trigger = meta.get("trigger", "").lower()
            activation = meta.get("activation", "").lower()
            always_on = meta.get("always_on", "").lower() == "true" or meta.get("alwayson", "").lower() == "true"
            top_preview = "\n".join(rec["lines"][:8]).lower()
            if trigger == "always_on" or activation == "always_on" or always_on or "trigger: always on" in top_preview:
                checks.append(
                    {
                        "check": "windsurf_always_on",
                        "harness": "windsurf",
                        "severity": "medium",
                        "location": rec["path"],
                        "detail": "Windsurf rule uses `Always On` activation; switch path/task-specific rules to `Glob` or `Model Decision`.",
                    }
                )

        # Copilot checks
        copilot_scoped = [
            rec for rec in prompt_records if re.match(r"(^|/)\.github/instructions/.*\.instructions\.md$", rec["path"], re.I)
        ]
        for rec in prompt_records:
            if rec["path"].lower() == ".github/copilot-instructions.md":
                if rec["lines_count"] > 150 and not copilot_scoped:
                    checks.append(
                        {
                            "check": "copilot_oversized_global",
                            "harness": "copilot",
                            "severity": "medium",
                            "location": rec["path"],
                            "detail": (
                                f"`.github/copilot-instructions.md` is {rec['lines_count']} lines with no scoped "
                                "`.github/instructions/*.instructions.md`; split language/path rules using `applyTo:`."
                            ),
                        }
                    )
        for rec in copilot_scoped:
            if "applyto" not in rec["meta"]:
                checks.append(
                    {
                        "check": "copilot_missing_apply_to",
                        "harness": "copilot",
                        "severity": "medium",
                        "location": rec["path"],
                        "detail": "Copilot `.instructions.md` file is missing `applyTo:` glob in YAML frontmatter.",
                    }
                )

        # Claude Code checks
        for rec in prompt_records:
            rel = rec["path"]
            if re.match(r"(^|/)CLAUDE(\.local)?\.md$", rel, re.I):
                file_dir = (root / rel).parent
                for lineno, line in _iter_non_fenced_lines(rec["lines"]):
                    for m in CLAUDE_IMPORT_RE.finditer(line):
                        raw_imp = m.group(1).rstrip(".,;:)`\"'")
                        if raw_imp.startswith(("~", "/")):
                            continue
                        if not (raw_imp.startswith("./") or KNOWN_LOCAL_EXT_RE.search(raw_imp)):
                            continue
                        clean_imp = _clean_candidate_ref(raw_imp, require_path_shape=True)
                        if not clean_imp:
                            continue
                        if not (root / clean_imp).exists() and not (file_dir / clean_imp).exists():
                            checks.append(
                                {
                                    "check": "claude_missing_import",
                                    "harness": "claude-code",
                                    "severity": "high",
                                    "location": f"{rel}:{lineno}",
                                    "detail": f"Claude Code `@import` target `{raw_imp}` was not found on disk.",
                                }
                            )
            elif re.match(r"(^|/)\.claude/rules/.*\.md$", rel, re.I):
                if rec["lines_count"] > 60 and "paths" not in rec["meta"]:
                    checks.append(
                        {
                            "check": "claude_unscoped_large_rule",
                            "harness": "claude-code",
                            "severity": "medium",
                            "location": rel,
                            "detail": (
                                f"Large `.claude/rules/` file ({rec['lines_count']} lines) has no `paths:` frontmatter "
                                "and loads every session; add `paths:` globs or move to `.claude/skills/`."
                            ),
                        }
                    )

        # Codex override coexistence in the same directory
        agents_dirs: dict[str, set[str]] = {}
        for rec in prompt_records:
            fname = rec["path"].rsplit("/", 1)[-1]
            parent = rec["path"].rsplit("/", 1)[0] if "/" in rec["path"] else "."
            if fname in ("AGENTS.md", "AGENTS.override.md"):
                agents_dirs.setdefault(parent, set()).add(fname)
        for parent, names in sorted(agents_dirs.items()):
            if {"AGENTS.md", "AGENTS.override.md"}.issubset(names):
                loc = f"{parent}/AGENTS.override.md" if parent != "." else "AGENTS.override.md"
                checks.append(
                    {
                        "check": "codex_override_coexistence",
                        "harness": "codex-agents",
                        "severity": "info",
                        "location": loc,
                        "detail": "`AGENTS.override.md` coexists with `AGENTS.md` in the same directory; verify override intent and avoid stale shadowing.",
                    }
                )

        # Nested multi-directory instruction layers (CLAUDE.md / AGENTS.md / GEMINI.md)
        family_entries: dict[str, list[tuple[int, str, str]]] = {}
        for rec in prompt_records:
            rel = rec["path"]
            fname_lower = rel.rsplit("/", 1)[-1].lower()
            if fname_lower in NESTED_INSTRUCTION_FAMILIES:
                raw_parent = rel.rsplit("/", 1)[0] if "/" in rel else "."
                norm_parent = (
                    "." if raw_parent.lower() in NESTED_ROOT_METADATA_DIRS.get(fname_lower, set()) else raw_parent
                )
                depth = 0 if "/" not in rel else rel.count("/")
                family_entries.setdefault(fname_lower, []).append((depth, rel, norm_parent))
        for fname_lower in ("claude.md", "agents.md", "gemini.md"):
            entries = family_entries.get(fname_lower, [])
            distinct_dirs = {parent for _, _, parent in entries}
            if len(distinct_dirs) >= 2:
                canonical_name, harness_name = NESTED_INSTRUCTION_FAMILIES[fname_lower]
                sorted_entries = sorted(entries, key=lambda item: (item[0], item[1].lower()))
                ordered_paths = [path for _, path, _ in sorted_entries]
                paths_list = ", ".join(f"`{p}`" for p in ordered_paths)
                checks.append(
                    {
                        "check": "nested_instruction_layers",
                        "harness": harness_name,
                        "severity": "medium",
                        "location": ordered_paths[0],
                        "detail": (
                            f"Nested `{canonical_name}` layers span {len(distinct_dirs)} directories ({paths_list}); "
                            "verify in Step 3 that deeper layers do not silently contradict or weaken parent safety, "
                            "approval, or workflow rules."
                        ),
                    }
                )

        # Aider .aider.conf.yml read: checks
        for rec in prompt_records:
            if rec["path"].lower().endswith(".aider.conf.yml"):
                checks.extend(_check_aider_conf(root, rec["path"], rec["lines"]))

        # Cross-harness root instruction drift
        root_hits: list[tuple[str, str]] = []
        for rec in prompt_records:
            rel_norm = rec["path"]
            for root_path, harness_name in ROOT_INSTRUCTION_FILES.items():
                if rel_norm.lower() == root_path.lower():
                    root_hits.append((rel_norm, harness_name))
        distinct_harnesses = {h for _, h in root_hits}
        if len(distinct_harnesses) >= 2:
            files_list = ", ".join(f"`{p}`" for p, _ in sorted(root_hits))
            checks.append(
                {
                    "check": "cross_harness_instruction_drift",
                    "harness": "multi-harness",
                    "severity": "medium",
                    "location": root_hits[0][0],
                    "detail": (
                        f"Multiple root instruction files coexist ({files_list}); audit for cross-harness drift and consider "
                        "a single source of truth with symlinks or thin pointers."
                    ),
                }
            )

    if mode in ("harness", "full") and code_records:
        for rec in code_records:
            missing = rec.get("missing_hooks") or []
            if missing:
                missing_str = " and ".join(f"`{name}`" for name in missing)
                checks.append(
                    {
                        "check": "partial_prefix_hook_coverage",
                        "harness": "harness-hooks",
                        "severity": "high",
                        "location": rec["path"],
                        "detail": (
                            f"Plugin mutates `event.system` / `system.push` inside `session.hook('context')` "
                            f"without registering {missing_str}; skipping compaction/generate hooks diverges the "
                            "cached prefix and causes cold re-prefills."
                        ),
                    }
                )

    return checks


def scan_repo(
    root: Path,
    mode: str,
    max_file_bytes: int = 512_000,
    max_hits_per_pattern: int = 30,
    include_tests: bool = False,
    max_files: int = 5000,
) -> dict[str, Any]:
    root = root.resolve()
    prompt_files: list[dict[str, Any]] = []
    prompt_records: list[dict[str, Any]] = []
    harnesses_detected: set[str] = set()
    code_files: list[str] = []
    code_records: list[dict[str, Any]] = []
    excluded_sensitive: list[str] = []
    skipped_symlinks: list[str] = []
    skipped_large_or_bin: list[str] = []
    skipped_self_skill: list[str] = []
    stale_path_candidates: list[dict[str, str]] = []
    files_walked = 0
    truncated = False

    is_harness_config_root = root.name.lower() in HARNESS_CONFIG_ROOT_NAMES
    is_agent_skills_repo = not is_harness_config_root and (
        root.name.lower() == "agent-skills"
        or (root / "skills" / "unhobble-audit" / "scripts" / "prescan.py").is_file()
    )

    prompt_findings: dict[str, dict[str, Any]] = {
        key: {"description": desc, "count": 0, "hits": []}
        for key, desc, _ in PROMPT_SIGNALS
    }
    harness_findings: dict[str, dict[str, Any]] = {
        key: {"description": desc, "count": 0, "hits": []}
        for key, desc, _ in HARNESS_SIGNALS
    }

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if truncated:
            break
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
            if not is_agent_skills_repo and (
                SELF_INSTALLED_SKILL_RE.search(rel_d)
                or (is_harness_config_root and rel_d.lower() == "skills/unhobble-audit")
            ):
                skipped_self_skill.append(rel_d)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if max_files > 0 and files_walked >= max_files:
                truncated = True
                break
            files_walked += 1

            fpath = cur_dir / fname
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                skipped_symlinks.append(rel)
                continue
            if is_sensitive(rel):
                excluded_sensitive.append(rel)
                continue

            harness_kind = detect_harness(rel, root_name=root.name)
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
                text, is_bin = decode_text_safe(raw)
                if is_bin:
                    skipped_large_or_bin.append(f"{rel} (binary)")
                    continue
            except OSError:
                continue

            lines = text.splitlines()
            is_aider_conf = rel.lower().endswith(".aider.conf.yml")
            if is_prompt and harness_kind is not None:
                harnesses_detected.add(harness_kind)
                effective_lines = (
                    [ln for ln in lines if not AIDER_SECRET_LINE_RE.search(ln)] if is_aider_conf else lines
                )
                effective_chars = sum(len(ln) for ln in effective_lines) if is_aider_conf else len(text)
                prompt_files.append(
                    {
                        "path": rel,
                        "harness": harness_kind,
                        "lines": len(lines),
                        "chars": effective_chars,
                        "approx_tokens": max(1, effective_chars // 4) if effective_chars > 0 else 0,
                    }
                )
                prompt_records.append(
                    {
                        "path": rel,
                        "harness": harness_kind,
                        "lines": lines,
                        "lines_count": len(lines),
                        "meta": parse_yaml_frontmatter(lines) if not is_aider_conf else {},
                    }
                )
            if is_code:
                code_files.append(rel)

            if is_prompt and not is_aider_conf and mode in ("prompt", "full"):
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
                if fpath.suffix.lower() in PLUGIN_HOOK_EXTS:
                    missing_hooks = _analyze_plugin_hook_coverage(text)
                    if missing_hooks:
                        code_records.append(
                            {
                                "path": rel,
                                "missing_hooks": missing_hooks,
                            }
                        )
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

    harness_specific_checks = run_harness_specific_checks(
        root,
        prompt_records,
        code_records=code_records,
        mode=mode,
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
            "files_walked": files_walked,
            "max_files": max_files,
            "truncated": truncated,
        },
        "exclusions": {
            "sensitive_files_skipped": excluded_sensitive,
            "symlinks_skipped": skipped_symlinks,
            "large_or_binary_skipped": skipped_large_or_bin,
            "self_skill_skipped": skipped_self_skill,
            "notice": (
                "Sensitive files (.env, credentials, private keys, agent settings, OpenCode/provider configs, MCP configs) "
                "and symbolic links were never opened or audited."
            ),
        },
        "stale_path_candidates": stale_path_candidates,
        "harness_specific_checks": harness_specific_checks,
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
    ]
    if report["exclusions"].get("self_skill_skipped"):
        skipped_list = ", ".join(f"`{p}`" for p in report["exclusions"]["self_skill_skipped"])
        out.append(f"- **Self-skill skipped**: {skipped_list} (installed `unhobble-audit` copy)")
    if inv.get("truncated"):
        out.append(
            f"- **Scale guardrail**: Scan truncated at `--max-files {inv['max_files']}` "
            f"({inv['files_walked']} files walked; pass `--max-files 0` to scan all)."
        )
    out.append("")

    if inv["prompt_files"]:
        out.append("## Largest Prompt / Instruction Files")
        out.append("| File | Harness | Lines | Approx Tokens |")
        out.append("| --- | --- | ---: | ---: |")
        for item in inv["prompt_files"][:15]:
            out.append(f"| `{item['path']}` | `{item['harness']}` | {item['lines']} | {item['approx_tokens']:,} |")
        out.append("")

    if report["harness_specific_checks"]:
        out.append("## Harness-Specific Checks (Deterministic)")
        for item in report["harness_specific_checks"]:
            out.append(
                f"- **[{item['severity'].upper()}] `{item['check']}`** (`{item['harness']}`) "
                f"at `{item['location']}` — {item['detail']}"
            )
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
            shown = data["hits"][:10]
            for hit in shown:
                snippet = hit["snippet"].replace("|", "\\|")
                out.append(f"- `{hit['location']}`: `{snippet}`")
            if len(data["hits"]) > len(shown):
                out.append(
                    f"- *(showing first {len(shown)} of {len(data['hits'])} matched lines "
                    f"({data['count']} total hits); run `--format json` for more)*"
                )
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
    parser.add_argument(
        "--max-files",
        type=int,
        default=5000,
        help="Maximum non-symlink files to walk before truncating (0 = unlimited, default: 5000)",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists() or not target.is_dir():
        print(f"Error: directory not found: {target}", file=sys.stderr)
        return 2
    if target.is_symlink():
        print(f"Error: refusing to scan symlink root directly: {target} (pass resolved path)", file=sys.stderr)
        return 2
    if args.max_files < 0:
        print("Error: --max-files must be >= 0", file=sys.stderr)
        return 2

    report = scan_repo(
        target,
        mode=args.mode,
        include_tests=args.include_tests,
        max_files=args.max_files,
    )
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
