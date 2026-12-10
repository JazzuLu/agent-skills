# Per-Harness Audit Profiles & Loading Mechanics

One-size-fits-all prompt cleanup misses harness-specific loading semantics, frontmatter scoping, override chains, and deterministic offloading mechanisms. Load the profile(s) matching `inventory.harnesses_detected` from `prescan.py` before grading findings.

---

## 1. Cross-Harness Drift (Multi-Harness Repos)

When `prescan.py` flags `cross_harness_instruction_drift` (two or more root instruction files such as `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `CONVENTIONS.md`, `.junie/guidelines.md`, `.rules`):

1. **Diff the root files semantically.** Flag contradictory build/test commands, divergent style rules, or stale workflow instructions that drifted after one file was updated and another wasn't.
2. **Recommend a Single Source of Truth (SSOT) pattern** where compatible:
   - Keep shared repo invariants in one primary file (commonly `AGENTS.md` or `CLAUDE.md`), and either symlink/import (`@AGENTS.md` in `CLAUDE.md`) or keep sibling files as thin harness-specific deltas rather than copy-pasted 200-line duplicates.
   - Exception: if two harnesses intentionally target different model tiers (e.g., `CLAUDE.md` for a frontier orchestrator vs a `small-worker` scene), keep them separate and grade each against its actual tier.

When `prescan.py` flags **`nested_instruction_layers`** (the same canonical family — `CLAUDE.md`, `AGENTS.md`, or `GEMINI.md` — appearing across 2 or more distinct directories, listed root → deeper dirs):

1. **Audit parent-to-child inheritance.** Verify that deeper directory files only add subtree-local invariants (build/test commands, module boundaries) rather than silently contradicting or weakening parent safety, approval, or workflow rules.
2. **Eliminate copy-paste drift.** Remove duplicated root instructions from nested layers so rules are maintained in one place.

---

## 2. Claude Code (`claude-code`)

- **Surfaces & Loading Mechanics**:
  - `CLAUDE.md` (repo root, parent dirs, and nested subdir files lazy-loaded when Claude reads/edits inside that subtree).
  - `CLAUDE.local.md` (personal/local override; should be gitignored).
  - `@path/to/file` imports inside `CLAUDE.md` (resolved recursively up to 5 hops; broken imports silently fail to load context).
  - `.claude/rules/*.md` — **always loaded at session start unless scoped with `paths:` YAML frontmatter globs** (e.g., `paths: ["src/api/**/*.ts"]`).
  - `.claude/skills/*/SKILL.md` — progressive disclosure (only `name` + `description` stay loaded; body loads on trigger).
  - `.claude/agents/*.md`, `.claude/commands/*.md`, `.claude/output-styles/*.md`.
- **Harness-Specific Audit Rules**:
  - **Broken `@import` chains** (`claude_missing_import`): verify every relative `@...` reference exists on disk.
  - **Unscoped `.claude/rules/*.md` bloat** (`claude_unscoped_large_rule`): large rules without `paths:` ride in every turn's context. Add `paths:` globs for domain/filetype rules, or move procedural workflows to `.claude/skills/*/SKILL.md`.
  - **`CLAUDE.local.md` vs `CLAUDE.md` conflicts**: flag overrides that contradict shared repo safety/test rules.
  - **Nested `CLAUDE.md` layers** (`nested_instruction_layers`): verify subdirectory `CLAUDE.md` files do not silently contradict or weaken root safety/approval rules.
  - **Offload mechanical rules from prose to Hooks**: rules like "always run prettier after editing", "never edit generated files", or "block `rm -rf`" are far more reliable as `.claude/settings.json` hooks (`PreToolUse`, `PostToolUse`, `Stop`) than prose shouting. (Remember: never read secret keys if inspecting settings; recommend hooks in the report without reading credential files.)
  - **Synergy with built-in `/doctor` & `prompt-audit`**: `unhobble-audit` complements Claude Code's built-in checks by adding 0-token pre-scanning, Hard Keep List protection, cross-harness drift checks, and `small-worker` tier calibration.

---

## 3. Codex CLI (`codex-agents`)

- **Surfaces & Loading Mechanics**:
  - Directory-scoped `AGENTS.md` + `AGENTS.override.md` walked from repo root down to `cwd`.
  - `AGENTS.override.md` overrides `AGENTS.md` in the same directory; `.agents/skills/*/SKILL.md` and `.codex/skills/*/SKILL.md` are lazy-loaded by frontmatter `description`.
- **Harness-Specific Audit Rules**:
  - **Override shadowing** (`codex_override_coexistence`): when `AGENTS.md` and `AGENTS.override.md` sit in the same directory, verify the override is intentional and hasn't silently stale-shadowed updated repo rules.
  - **Nested `AGENTS.md` duplication** (`nested_instruction_layers`): subdir `AGENTS.md` files often copy-paste root build/git rules instead of stating only subtree-local invariants, or silently weaken parent safety/approval rules.
  - **Keep sandbox & verification rails clean**: Codex relies on explicit test/build verification commands and sandbox boundaries; keep concrete command recipes and approval boundaries intact while offloading repeatable multi-step runbooks into `.agents/skills/`.

---

## 4. Antigravity / Gemini CLI (`antigravity-gemini`)

- **Surfaces & Loading Mechanics**:
  - `GEMINI.md` and `.gemini/rules/*.md` are always loaded in context (direct per-turn token tax).
  - `.gemini/skills/*/SKILL.md` and `.agents/skills/*/SKILL.md` are lazy-loaded; `.gemini/commands/` defines custom commands.
- **Harness-Specific Audit Rules**:
  - **Always-loaded procedural bloat**: large step-by-step workflows sitting in `GEMINI.md` or `.gemini/rules/` should move into lazy-loaded `.gemini/skills/` or `.agents/skills/`.
  - **Nested `GEMINI.md` layers** (`nested_instruction_layers`): verify subdirectory `GEMINI.md` files do not silently contradict or weaken root safety, approval, or workflow rules.
  - **Subagent delegation calibration**: check for standing mandates ("always spawn a subagent for every read/search") that force cold-start subagent hops on 1–2 file lookups when direct reads are faster and cheaper.

---

## 5. Cursor (`cursor`)

- **Surfaces & Loading Mechanics**:
  - `.cursor/rules/*.mdc` (and `.md`) governed by YAML frontmatter:
    - `alwaysApply: true` → loaded on every prompt.
    - `globs: ["**/*.tsx"]` → auto-attached when matching files are in context.
    - `description: "..."` (with `alwaysApply: false` and no `globs`) → agent-requested when relevant.
  - Legacy `.cursorrules` (deprecated single root file).
  - `.cursor/skills/*/SKILL.md`, `.cursor/commands/*.md`.
- **Harness-Specific Audit Rules**:
  - **`alwaysApply: true` bloat** (`cursor_always_apply`): audit every rule with `alwaysApply: true`. If it applies only to specific languages, frameworks, or folders, switch to `globs:` or `description:`.
  - **Legacy `.cursorrules` coexistence** (`cursor_legacy_coexistence`): when `.cursorrules` coexists with `.cursor/rules/`, check for contradictory guidance and recommend migrating into scoped `.cursor/rules/*.mdc` before retiring `.cursorrules`.

---

## 6. Windsurf (`windsurf`)

- **Surfaces & Loading Mechanics**:
  - `.windsurf/rules/*.md` with activation modes: `Always On` (`trigger: always_on`), `Glob`, `Model Decision` (description-triggered), and `Manual`.
  - `.windsurf/workflows/*.md`, `.windsurf/skills/*/SKILL.md`, and legacy `.windsurfrules`.
- **Harness-Specific Audit Rules**:
  - **`Always On` bloat** (`windsurf_always_on`): convert domain-specific or filetype-specific `always_on` rules to `Glob` or `Model Decision` activation.
  - **Legacy `.windsurfrules` coexistence** (`windsurf_legacy_coexistence`): consolidate `.windsurfrules` into `.windsurf/rules/*.md` to eliminate silent rule conflicts.

---

## 7. GitHub Copilot (`copilot`)

- **Surfaces & Loading Mechanics**:
  - `.github/copilot-instructions.md` — global repository instructions loaded on every chat/coding turn.
  - `.github/instructions/*.instructions.md` — path-scoped instructions controlled by `applyTo:` glob in YAML frontmatter (e.g., `applyTo: "**/*.py"`).
  - `.github/prompts/*.prompt.md` and `.github/agents/*.agent.md`.
- **Harness-Specific Audit Rules**:
  - **Oversized global file** (`copilot_oversized_global`): if `.github/copilot-instructions.md` exceeds ~150 lines with no `.github/instructions/*.instructions.md`, split language/directory rules into `applyTo:`-scoped files.
  - **Missing `applyTo:` frontmatter** (`copilot_missing_apply_to`): `.instructions.md` files without `applyTo:` may fail to attach as intended; flag as High/Medium config bug.

---

## 8. Cline / Roo Code / Kilo (`cline-roo`)

- **Surfaces & Loading Mechanics**:
  - Cline: `.clinerules` (single file or directory of `.clinerules/*.md` files).
  - Roo Code: `.roorules`, `.roorules/*.md`, `.roo/rules/*.md`, mode-specific `.roo/rules-<mode>/*.md`, and `.roomodes` (JSON/YAML custom modes with `roleDefinition` & `customInstructions`).
  - Kilo: `.kilocoderules`, `.kilocode/rules/*.md`.
- **Harness-Specific Audit Rules**:
  - **`.roomodes` specialist sprawl (P4)**: look for multiple custom modes sharing identical tools and differing only in minor persona/filter text; consolidate unless permission/tool confinement differs.
  - **Mode vs global rule conflicts**: check `.roomodes` `customInstructions` against `.clinerules` / `.roorules` / `.roo/rules/` for contradictory prohibitions or workflow steps.
  - **Monolithic `.clinerules` file**: recommend splitting large single-file `.clinerules` into focused `.clinerules/*.md` modules if distinct domains are mixed.

---

## 9. OpenCode / Pi (`opencode-pi` + `generic-skills-prompts`)

- **Surfaces & Loading Mechanics**:
  - `AGENTS.md`, `.opencode/**/*.md` (commands, agents, prompts), `.pi/skills/`, `.pi/prompts/`, `.pi/agents/`, and project-level `scenes/*.md`, `skills/*/SKILL.md`, `prompts/*.md`.
  - Pi runtime extensions (TypeScript) and scene frontmatter (`access`, `max_turns`, `thinking`) enforce deterministic execution bounds.
- **Harness-Specific Audit Rules**:
  - **Prose vs deterministic runtime guards**: if a rule bans writes in read-only scenes or caps iterations in prose while a Pi extension / runtime guard already enforces it (or *should* enforce it), avoid duplicating shouting prose or migrate mechanical bans into runtime guards.
  - **Brain-Hands `mixed` tier calibration**: audit `AGENTS.md` / Brain prompts against `frontier`, and keep cheap worker `scenes/*.md` graded against `small-worker` (never strip explicit worker schemas or step checklists).

---

## 10. Kiro / Amazon Q, Continue, Aider, Trae, Junie, Zed, OpenHands

| Harness | Surfaces | Key Audit Focus |
| --- | --- | --- |
| **Kiro / Amazon Q** (`kiro-amazonq`) | `.kiro/steering/*.md`, `.amazonq/rules/*.md` | Check Kiro `inclusion:` frontmatter (`always` vs `fileMatch` with `fileMatchPattern` vs `manual`); move path-specific steering off `always`. |
| **Continue** (`continue`) | `.continue/rules/*.md` | Check YAML frontmatter (`globs`, `regex`, `alwaysApply`, `description`); scope language rules instead of `alwaysApply: true`. |
| **Aider** (`aider`) | `CONVENTIONS.md`, `.aider.conf.yml` | Verify `.aider.conf.yml` `read:` paths exist (`aider_missing_read_ref`) without reading API keys; keep `CONVENTIONS.md` concise since it loads in full every session. |
| **Trae** (`trae`) | `.trae/rules/*.md` | Split monolithic rule files into focused modules; strip dated model scaffolding and pressure walls. |
| **JetBrains Junie** (`junie`) | `.junie/guidelines.md`, `.junie/rules/*.md` | Keep `guidelines.md` focused on real build/test commands and architectural invariants; remove generic coding etiquette. |
| **Zed** (`zed`) | `.rules` | Single global root file — watch token budget, stale commands, and cross-harness drift if `AGENTS.md`/`CLAUDE.md` also exist. |
| **OpenHands** (`openhands`) | `.openhands/microagents/*.md` | Check `triggers:` frontmatter on microagents; domain microagents missing `triggers:` load unconditionally as repo-wide bloat. |
