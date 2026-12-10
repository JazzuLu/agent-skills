# agent-skills

Public, **cross-harness & provider-agnostic** skills for AI coding agents — built to work out of the box across **Claude Code, Codex CLI, Antigravity / Gemini CLI, OpenCode, Pi, Cursor, Windsurf, Cline / Roo, and GitHub Copilot**.

Core design philosophy: **deterministic scripts first (0 tokens), model judgment second, hard safety boundaries always.**

---

## Available Skills

| Skill | What it does | Path |
| --- | --- | --- |
| **`unhobble-audit`** | Cross-harness prompt & agent harness audit ("unhobbling" checkup). Absorbs Anthropic's `prompt-audit` + `harness-audit` methodology (Groups P1–P4 & H1–H4), generalizes it to all agent harnesses & model providers, adds a zero-token Python pre-scanner, and enforces a strict Hard Keep List. Read-only by default. | [`skills/unhobble-audit/`](skills/unhobble-audit/) |

---

## Why `unhobble-audit`?

Anthropic's *Unhobbling agent harnesses* post and built-in `/doctor prompt-audit` / `/claude-api harness-audit` commands are genuinely useful — not because they "blindly delete 80% of your prompt", but because they expose stale workarounds, contradictory rules, and protocol bugs.

However, testing the official built-in audits on real repositories revealed four practical limits:

1. **Vendor & harness lock-in**: Anthropic's official `harness-audit` only audits Claude API routes and stops on non-Anthropic harnesses; `prompt-audit` is coupled to Claude-specific migration tables.
2. **Heavy & slow (~174 KB pure prose)**: Pure LLM scanning takes ~1.5–2.5 minutes even on small repos, and requires Git ≥ 2.45 for provenance (skipping git history on Ubuntu 24.04's default Git 2.43).
3. **Model-tier blind spot**: A guardrail that is dead weight on a frontier model (Opus 5.5 / Fable 5.2 / GPT-6 / Gemini 4 / Grok 4.7) can still be load-bearing for a cheap/small worker model in a Brain-Hands workflow.
4. **Risk of over-pruning**: Real community logs show that blindly deleting completion checks or safety rails saves tokens while letting serious bugs slip through.

`unhobble-audit` keeps the rigor of Anthropic's P1–P4 / H1–H4 framework while fixing all four gaps:

- **Works across every major agent harness**: automatically detects and inventories `CLAUDE.md` / `.claude/`, `AGENTS.md` / `.agents/` / `.codex/`, `GEMINI.md` / `.gemini/`, `.cursor/rules/*.mdc`, `.windsurf/rules/`, `.clinerules` / `.roorules`, `.github/copilot-instructions.md`, and `SKILL.md` / `scenes/` / `prompts/`.
- **Zero-token deterministic pre-scan** (`scripts/prescan.py`, Python 3 stdlib only): scans a repo in <0.1s at 0 tokens — mapping approx token cost, pressure words, hedges, dated scaffolds, stale local path refs, and harness code risks, while skipping `.env`, credentials, settings, MCP configs, symlinks, and test noise.
- **Model-tier aware**: grades each surface against `frontier`, `small-worker`, or `mixed` (Brain-Hands).
- **Hard Keep List**: forbids auto-deleting security/permission gates, approval steps for irreversible actions, written Definition of Done / external tests, domain context, or small-worker rails.
- **Read-only by default**: outputs a 4-part artifact (Scope & Exclusions → Executive Summary + Confirmed Keep List → Confidence-Ranked Findings → Proposed Diff + 1-change-at-a-time A/B Verification Plan).

---

## Install Across Any Agent Harness

### Option 1: Universal CLI (`npx skills`)

```bash
npx skills add JazzuLu/agent-skills --skill unhobble-audit
```

### Option 2: Install into a Specific Harness

Clone once and copy or symlink `skills/unhobble-audit` into your harness's skills directory:

| Agent Harness | User-level Skills Path | Project-level Skills Path |
| --- | --- | --- |
| **Claude Code** | `~/.claude/skills/unhobble-audit` | `.claude/skills/unhobble-audit` |
| **Codex CLI** | `~/.codex/skills/unhobble-audit` | `.agents/skills/unhobble-audit` |
| **Antigravity / Gemini CLI** | `~/.gemini/skills/unhobble-audit` | `.agents/skills/unhobble-audit` |
| **OpenCode / Pi** | `~/.agents/skills/unhobble-audit` | `.agents/skills/unhobble-audit` |
| **Cursor / Windsurf / Cline / Copilot** | Reference `skills/unhobble-audit/SKILL.md` directly in chat or copy into `.agents/skills/` | `.agents/skills/unhobble-audit` |

### Option 3: Run the Zero-Token Pre-Scanner Standalone

```bash
python3 -I skills/unhobble-audit/scripts/prescan.py /path/to/repo --mode full --format markdown
```

Flags:
- `--mode prompt | harness | full` (default: `full`)
- `--format markdown | json` (default: `markdown`)
- `--include-tests` (include test files when scanning harness code signals)

---

## Verification

Run the zero-dependency test suite:

```bash
python3 -m unittest discover -s skills/unhobble-audit/tests -v
```

---

## License

[MIT](LICENSE)
