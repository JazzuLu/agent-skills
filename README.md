# agent-skills

Public, **cross-harness & provider-agnostic** skills for AI coding agents — built to work out of the box across **Claude Code, Codex CLI, Antigravity / Gemini CLI, OpenCode, Pi, Cursor, Windsurf, Cline / Roo Code / Kilo, GitHub Copilot, Kiro / Amazon Q, Continue, Aider, Trae, JetBrains Junie, Zed, and OpenHands**.

Core design philosophy: **deterministic scripts first (0 tokens), model judgment second, hard safety boundaries always.**

---

## Available Skills

| Skill | What it does | Path |
| --- | --- | --- |
| **`unhobble-audit`** | Cross-harness prompt & agent harness audit ("unhobbling" checkup). Builds on Anthropic's `prompt-audit` + `harness-audit` methodology (Groups P1–P4 & H1–H4), generalizes it to 15+ agent harnesses & model providers with per-harness loading profiles, adds a zero-token Python pre-scanner, and enforces a strict Hard Keep List. Read-only by default. | [`skills/unhobble-audit/`](skills/unhobble-audit/) |

---

## Why `unhobble-audit`?

Anthropic's *Unhobbling agent harnesses* guidance and built-in `/doctor prompt-audit` / `/claude-api harness-audit` commands are genuinely valuable — not because they "blindly delete 80% of your prompt", but because they expose stale workarounds, contradictory rules, and protocol bugs.

However, applying the official built-in audits across real multi-agent repositories runs into four practical limits:

1. **Vendor & harness lock-in**: Anthropic's official `harness-audit` focuses on Claude API routes, and `prompt-audit` is tied to Claude-specific migration tables rather than Cursor `.mdc`, Windsurf rules, Copilot `applyTo:` globs, Roo `.roomodes`, or multi-harness drift.
2. **Heavy & slow (~174 KB pure prose)**: Pure LLM scanning takes ~1.5–2.5 minutes even on small repos and assumes Git ≥ 2.45 for full provenance (skipping git history on older distros like Ubuntu 24.04's Git 2.43).
3. **Model-tier blind spot**: A guardrail that is dead weight on a frontier model (Opus 5.5 / Fable 5.2 / GPT-6 / Gemini 4 / Grok 4.7) can still be load-bearing for a cheap/small worker model in a Brain-Hands workflow.
4. **Risk of over-pruning**: Blindly stripping completion checks or safety rails saves tokens while letting silent regressions slip through.

`unhobble-audit` preserves the rigor of the P1–P4 / H1–H4 framework while solving all four gaps:

- **Covers every mainstream agent harness**: automatically detects and inventories **Claude Code** (`CLAUDE.md`, `CLAUDE.local.md`, `.claude/{rules,skills,agents,commands,output-styles}`), **Codex CLI** (`AGENTS.md`, `AGENTS.override.md`, `.agents/skills`, `.codex/skills`), **Antigravity / Gemini CLI** (`GEMINI.md`, `.gemini/{rules,skills,agents,commands}`), **Cursor** (`.cursorrules`, `.cursor/rules/*.{mdc,md}`), **Windsurf** (`.windsurfrules`, `.windsurf/{rules,workflows,skills}`), **Cline / Roo Code / Kilo** (`.clinerules`, `.roorules`, `.roo/rules*`, `.roomodes`, `.kilocode/rules`), **GitHub Copilot** (`.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`), **OpenCode / Pi** (`.opencode/`, `.pi/`, `scenes/`, `skills/*/SKILL.md`), **Kiro / Amazon Q** (`.kiro/steering/`, `.amazonq/rules/`), **Continue** (`.continue/rules/`), **Aider** (`CONVENTIONS.md`, `.aider.conf.yml`), **Trae** (`.trae/rules/`), **JetBrains Junie** (`.junie/guidelines.md`), **Zed** (`.rules`), and **OpenHands** (`.openhands/microagents/`).
- **Per-harness loading profiles & deterministic checks** ([`references/harness-profiles.md`](skills/unhobble-audit/references/harness-profiles.md)): checks Cursor `alwaysApply: true` & legacy `.cursorrules` coexistence, Windsurf `Always On` & `.windsurfrules`, Copilot oversized global instructions & missing `applyTo:`, Claude Code broken `@import`s & unscoped `.claude/rules/*.md`, Codex `AGENTS.override.md` shadowing, Aider `read:` targets (with secret-line redaction), nested multi-directory instruction layers (`nested_instruction_layers` across `CLAUDE.md` / `AGENTS.md` / `GEMINI.md`), plugin KV-cache hook coverage (`partial_prefix_hook_coverage` & `dynamic_system_mutation`), and cross-harness root instruction drift.
- **Zero-token deterministic pre-scan** (`scripts/prescan.py`, Python 3 stdlib only): scans a repo in <0.1s at 0 tokens — mapping approx token cost, pressure words, hedges, dated scaffolds, stale local path refs / Markdown links, and harness code signals, with `--max-files` scale guardrails while skipping `.env*`, `.claude.json`, `.npmrc`, `.netrc`, `auth.json`, `credentials.*`, `*secret*`/`*token*` config files, private keys (`*.pem`, `*.key`, `*.p8`, `*.p12`), `kubeconfig`, `.mcp.json`, settings, symlinks, and test noise.
- **Optional runtime trace/usage cross-check**: when sanitized logs or traces are provided (Step 1.5), extracts aggregate `stop_reason`, per-turn cache hit rate, truncation rate, and repeated tool failures to confirm static findings without reading raw secrets or executing repo code.
- **Model-tier aware**: grades each surface against `frontier`, `small-worker`, or `mixed` (Brain-Hands).
- **Hard Keep List**: forbids auto-deleting security/permission gates, approval steps for irreversible actions, written Definition of Done / external tests, domain context, or small-worker rails.
- **Read-only by default**: outputs a 4-part artifact (Scope & Exclusions → Executive Summary + Confirmed Keep List → Confidence-Ranked Findings → Proposed Diff + 1-change-at-a-time A/B Verification Plan with required multi-turn Prompt Cache Hit Rate Regression Check).

---

## Install Across Any Agent Harness

### Option 1: Universal CLI (`npx skills`)

```bash
npx skills add JazzuLu/agent-skills --skill unhobble-audit
```

### Option 2: Install into a Specific Harness

Clone once and copy or symlink `skills/unhobble-audit` into your harness's skills or rules directory:

| Agent Harness | User-level Path | Project-level Path |
| --- | --- | --- |
| **Claude Code** | `~/.claude/skills/unhobble-audit` | `.claude/skills/unhobble-audit` |
| **Codex CLI** | `~/.codex/skills/unhobble-audit` | `.agents/skills/unhobble-audit` |
| **Antigravity / Gemini CLI** | `~/.gemini/skills/unhobble-audit` | `.agents/skills/unhobble-audit` or `.gemini/skills/unhobble-audit` |
| **OpenCode / Pi** | `~/.agents/skills/unhobble-audit` | `.agents/skills/unhobble-audit` or `.opencode/skills/unhobble-audit` |
| **Cursor / Windsurf / Cline / Roo / Kilo / Copilot** | `~/.agents/skills/unhobble-audit` (or reference `SKILL.md` in chat) | `.agents/skills/unhobble-audit` (or `.cursor/skills/` / `.windsurf/skills/`) |
| **Kiro / Continue / Trae / Junie / Zed / Aider / OpenHands** | Reference `skills/unhobble-audit/SKILL.md` in chat or copy into `.agents/skills/` | `.agents/skills/unhobble-audit` |

### Option 3: Run the Zero-Token Pre-Scanner Standalone

```bash
python3 -I skills/unhobble-audit/scripts/prescan.py /path/to/repo --mode full --format markdown
```

Flags:
- `--mode prompt | harness | full` (default: `full`)
- `--format markdown | json` (default: `markdown`)
- `--include-tests` (include test files when scanning harness code signals)
- `--max-files N` (maximum non-symlink files to walk before truncating; `0` = unlimited, default: `5000`)

---

## Verification

Run the zero-dependency test suite:

```bash
python3 -m unittest discover -s skills/unhobble-audit/tests -v
```

---

## License

[MIT](LICENSE)
