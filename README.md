# agent-skills

Public, provider-agnostic skills for AI coding agents (Claude Code, Codex, Antigravity, OpenCode, Pi, Cursor, etc.).

Built around one design principle: **deterministic scripts first (0 tokens), model judgment second, strict safety boundaries always.**

---

## Available Skills

| Skill | What it does | Path |
| --- | --- | --- |
| **`unhobble-audit`** | Provider-agnostic prompt & agent harness audit ("unhobbling" checkup). Runs a zero-token Python pre-scanner first, then separates dated model workarounds from load-bearing safety/completion boundaries. Never edits files without explicit consent. | [`skills/unhobble-audit/`](skills/unhobble-audit/) |

---

## Why `unhobble-audit`?

Anthropic's *Unhobbling agent harnesses* post and built-in `/doctor prompt-audit` / `/claude-api harness-audit` commands sparked a wave of "delete 80% of your prompt" advice — and also real-world pushback when teams stripped too much and started missing bugs.

After testing Anthropic's built-in audits on real repos, four practical gaps stood out:

1. **Vendor lock-in**: Anthropic's official `harness-audit` only audits Claude API routes and stops on non-Anthropic harnesses. Most real setups route across Claude, Codex/GPT, Gemini, DeepSeek, or local CLIs.
2. **Heavy & slow (~174 KB pure prose)**: The official guides rely purely on LLM reading and require Git ≥ 2.45 for provenance (which skips history on Ubuntu 24.04's default Git 2.43).
3. **Model-tier blind spot**: A guardrail that is dead weight on a frontier model (Opus 5.5 / GPT-6 / Gemini 4) can still be load-bearing for a cheap/small worker model in a Brain-Hands workflow.
4. **Risk of over-pruning**: Real community logs show that cutting completion checks or safety rails saves tokens while letting real bugs slip through.

`unhobble-audit` addresses all four:

- **Zero-token deterministic pre-scan** (`scripts/prescan.py`, Python 3 stdlib only): instantly maps prompt surfaces, approx token cost, pressure-word density (`MUST`/`NEVER`/`CRITICAL` & Chinese equivalents), dated scaffolds, and harness code risks — while excluding `.env`, keys, settings, MCP secrets, and symlinks.
- **Provider-agnostic & tier-aware**: explicitly grades findings against `frontier`, `small-worker`, or `mixed` (Brain-Hands) model tiers.
- **Hard Keep List**: forbids auto-deleting security/permission gates, approval steps for irreversible actions, written Definition of Done / external tests, domain context, or small-worker rails.
- **Read-only by default**: outputs a 4-part artifact (Scope & Exclusions → Executive Summary + Confirmed Keep List → Confidence-Ranked Findings → Proposed Diff + 1-change-at-a-time A/B Verification Plan).

---

## Quick Start

### Install via `skills` CLI (cross-agent)

```bash
npx skills add JazzuLu/agent-skills --skill unhobble-audit
```

### Install manually (Claude Code / Codex / OpenCode / Antigravity / Pi)

Copy `skills/unhobble-audit/` into your agent's skills directory (e.g., `~/.claude/skills/unhobble-audit/` or `.agents/skills/unhobble-audit/`).

### Run the zero-token pre-scanner standalone

```bash
python3 -I skills/unhobble-audit/scripts/prescan.py /path/to/repo --mode full --format markdown
```

Modes: `prompt` | `harness` | `full` (default). Output formats: `markdown` (default) | `json`.

---

## Verification

Run the zero-dependency test suite:

```bash
python3 -m unittest discover -s skills/unhobble-audit/tests -v
```

---

## License

[MIT](LICENSE)
