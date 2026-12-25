# Cross-Harness Anti-Pattern Reference & Keep-List Matrix

Adapted from real-world agent engineering and Anthropic's `prompt-audit` / `harness-audit` methodology — generalized so it works across **every agent harness** (Claude Code, Codex CLI, Antigravity / Gemini CLI, OpenCode, Pi, Cursor, Windsurf, Cline / Roo Code / Kilo, GitHub Copilot, Kiro / Amazon Q, Continue, Aider, Trae, JetBrains Junie, Zed, OpenHands, and custom API harnesses) and **every model family**. See [`harness-profiles.md`](harness-profiles.md) for per-harness loading mechanics and migration paths.

---

## 1. Core Principle: Model-Relative Fit, Not Blind Trimming

A guardrail that was load-bearing on an older or smaller model becomes pure tax (or active harm) on a frontier model — **and vice versa**: stripping rules tuned for a cheap worker model causes silent failures.

Always grade each file against the **model tier that actually reads it**:

- **`frontier`**: current flagship coding/reasoning models (e.g., Claude Opus 5.6 / Sonnet 5.6 / Opus 5.5 / Fable 5.2, GPT-6, Gemini 4 Pro/Neon, Grok 4.7). Native planning, self-verification, adaptive thinking.
- **`small-worker`**: cheap/fast worker models used for scoped extraction, summaries, or mechanical edits. Still benefit from tight schemas, short checklists, and explicit tool triggers.
- **`mixed`**: Brain-Hands / orchestrator-worker setups. Audit Brain instructions against `frontier`, and worker scene prompts against `small-worker`.

**The deletion question for every line:** *Could the target model already know this, or do this reliably on its own?*
- **Context only the author knows** (product, audience, environment quirks, quality bar, reasons behind constraints) → **Keep**.
- **Workarounds for retired models or restatements of trained defaults** → **Removal/rewrite candidate**.

---

## 2. Prompt & Configuration Anti-Patterns (Groups P1–P4)

### Group P1 — Dated Prompt Text

| Pattern | Why it hurts on `frontier` | Safe action | Keep exception |
| --- | --- | --- | --- |
| **Pressure inflation** (`MUST`/`NEVER`/`CRITICAL`/`IMPORTANT` walls, `!!`, generic "be extra careful") | Frontier models follow instructions literally; shouting everywhere flattens priority and triggers anxious over-checking. | State constraints plainly at normal volume + attach the concrete `because`. | Keep calibrated urgency in **routing/trigger text** (skill `description`) and irreversible safety gates. |
| **Hedges on real requirements** (`try to`, `if possible`, `ideally`) | Frontier models read hedges literally as permission to skip the requirement. | Rewrite as plain imperative (`Include a summary.`). | Keep only when the item is genuinely optional. |
| **Generic verification rituals** ("double-check your work", "re-read every edited file to verify it saved") | Duplicates native self-verification; adds pure token/turn cost. | Remove generic ritual; keep **specific completion criteria** or external deterministic checks (tests/lint). | Keep checks targeting silent tool failures (e.g., "script exits 0 on partial failure; read its log"). |
| **Dated reasoning scaffolds** (`<scratchpad>`, `think step-by-step`, "write out all reasoning", forced `think` tool, or bare `"only the number"` on multi-step calc at low/medium effort) | Redundant on thinking models; burns output tokens; asking for raw reasoning reproduction can trigger refusals; bare `"answer directly"` / `"only the number"` degrades multi-step calculations at low effort. | Control reasoning depth via harness/API `effort` or thinking settings, not prose; keep full calculation guidance on low-effort routes. | Keep when the user-facing deliverable itself is a worked explanation (e.g., tutoring), or when `"plan first"` specifies user-facing output order rather than internal planning ritual. |
| **Over-specified choreography & prohibition walls** (rigid `STEP 1..10` for open-ended work; unreasoned `Do not / Never` style lists) | Freezes an older model's rigid plan; negative tic lists can anchor the model toward the banned phrase; banning markup/footnotes can suppress citations on literal followers. | State outcomes, constraints, and verification method; restate style positively. | Keep exact step scripts for **fragile/irreversible operations** (deploys, migrations, auth, publishing) and explicit named-default style lists (e.g., frontend design palettes). |
| **Output-shaping choreography & blanket writing-style rules** (`every N tool calls`, `hold all findings`, `don't narrate`, numeric word caps, `never use bullets`, grammar-sacrificing brevity / "caveman" / controlled language like STE-100, bare `"be concise"`) | Tuned against chatty or over-formatting older models; causes silent long runs, starved reasoning, or clipped completeness-critical answers. | Remove cadence/caps and blanket style crunches; prefer `"keep replies to the length the question needs"` or concrete audience guidance. | Keep **strict length limits enforced by downstream code/parsers** (e.g., slice/reject at N chars) and **accessibility / reader-need simplicity** rules. |
| **Fossils, migration-relative phrasing & patch accretion** (retired model names, `"X now works differently"`, accumulated one-off incident rules) | The model never saw the old prompt; special-case mazes cause erratic behavior. | Write current rules cleanly as if they always existed; generalize principles or enforce via tests/hooks. | Keep documented workarounds for bugs that **still reproduce** on the target model. |

### Group P2 — Brittle Harness Configs & Cross-File Conflicts

Applies across `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules/*.mdc`, `.windsurf/rules/*.md`, `.clinerules` / `.roorules` / `.roomodes`, `.github/copilot-instructions.md` & `.github/instructions/*.instructions.md`, `.kiro/steering/*.md`, `.continue/rules/*.md`, `CONVENTIONS.md`, `.trae/rules/*.md`, `.junie/guidelines.md`, `.rules`, `.openhands/microagents/*.md`, and `skills/*/SKILL.md`:

| Pattern | Why it hurts | Safe action |
| --- | --- | --- |
| **Stale local paths, flags, or commands** | Rot silently as code ships; sends agents hunting dead files. | Statically verify relative paths/scripts (never execute them); `rewrite` or `remove` contradicted claims. |
| **Cross-file contradictions & nested layers** (e.g., root `AGENTS.md` / `CLAUDE.md` vs a `SKILL.md`, or `nested_instruction_layers` across root + subdirs) | Loaded together, models settle unpredictably (often picking the more cautious rule) or deeper layers silently weaken parent rules; loaded separately, behavior flips. | Quote both locations (sorted root → deeper dirs). Use git history to see which is newer; **always `flag` (never auto-edit) if changing a prohibition, deletion, approval gate, or safety rule.** |
| **Blanket approval rules** (`ask before any change`, `confirm every edit`) | Stops routine reversible work or trains users to blindly click yes. | Narrow to **named irreversible/external/shared actions** with reasons; enforce hard gates in code/hooks rather than prose alone. |
| **Recency-trap rules & trigger enumeration** | One session's pothole becomes a permanent tax; bloated query-example lists ride in every turn's context. | Keep rules that prevent recurring failures; describe skill triggers by generalized **intent categories**. |

### Group P3 — Tool Descriptions (Precision Over Brevity)

> **Counter-intuitive rule:** Tool descriptions are usually **under-described**, not too long. Treat every tool description like a man page: **contract and mechanics in, behavioral shouting and fake dialogues out.**

- **Add** when under-described (< 3 sentences, missing parameter semantics, missing when-not-to-use, or missing caveats on what the tool does *not* return).
- **Dial back** behavioral steering (`CRITICAL: ALWAYS use X, NEVER use Y`) into plain functional boundaries.
- **Move** worked examples and multi-step tutorials out of tool schemas into lazy-loaded `SKILL.md` / reference files.
- **Delete** duplicate prose tool lists in the system prompt that shadow the native tool schema.

### Group P4 — Request Architecture & Deterministic Offloading

- **LLM executing a deterministic plan**: routing, sorting, filtering, counting, or formatting whose inputs fully determine outputs → move back to plain code/scripts (0 tokens).
- **Redundant specialist sub-agents**: two agent definitions sharing tools and prompts, differing only in a filter/parameter → fold into one agent taking that parameter.
- **Cache-hostile prefix ordering**: dynamic timestamps, UUIDs, or per-user data placed above stable instructions → move dynamic content to the end or user turn.
- **No token / cache / cost accounting**: without visibility into uncached input, `cache_creation`, `cache_read` ratio (`cache_read / (input + cache_creation + cache_read)`), TTFT, output tokens, and cost per completed task across multi-turn runs, cleanup cannot be verified → recommend adding logging first and enforcing the **Prompt Cache Hit Rate Regression Check** (run ≥ 2–3 consecutive turns in the same session before/after changes; revert immediately if turn 2+ cache hit rate drops or triggers cold re-prefill).

---

## 3. Harness Code Anti-Patterns (Groups H1–H4)

### Group H1 — Guards Newer Models No Longer Need

| Pattern | Assumption that went stale | Safe action | Keep exception |
| --- | --- | --- | --- |
| **Redundant `read-before-edit` gate** | Model edits blind without reading. | Remove if evals hold; keep tool descriptions truthful. | **Keep staleness checks** (detecting external file modification since last read). |
| **Mandatory `todo` / `plan` / `think` tool** | Model loses its plan mid-run. | Let frontier models plan natively; drop required tool calls. | Keep when a UI explicitly renders the structured task list for the user. |
| **Fixed context resets / sprint rotation** | Model collapses as context grows. | Prefer continuous sessions with compaction when needed. | Keep intentional isolation for parallel fan-out or Brain-Hands KV-cache protection. |
| **Per-step / per-tool-call LLM reviewer** | Second look on every step improves accuracy. | Move quality review to **once at task completion** (deterministic checks first, optional final independent diff review). | **Never remove** a dedicated safety, security, or permission policy classifier. |
| **Org-chart specialist sub-agents** (cold-start handoffs reading the same data) | One model cannot hold multiple domains. | Consolidate into one loop + lazy-loaded skills/tools; test one fold at a time. | Keep sub-agents for **permission confinement**, **parallelism**, **context-size isolation**, or **Brain-Hands cost routing**. |
| **Always-loaded giant tool catalogs / over-narrow tools** | Model needs every action pre-wrapped. | Defer/lazy-load rarely used tools; prefer sandboxed general tools (shell/SQL) where safe. | **Keep narrow tools that enforce a security, approval, or permission boundary.** |

### Group H2 — Per-Model Settings (Re-Calibrate, Never Blindly Delete)

Re-evaluate at every model upgrade instead of deleting wholesale:
- **Delegation policy** (when to work directly vs spawn sub-agents; keep hard concurrency/depth ceilings in code).
- **Completion verification** (keep written Definition of Done checks & deterministic tests; drop empty "check again" rituals).
- **Progress narration** (keep UI rendering facts; tune verbosity per model).
- **Autonomy & stop conditions** (keep explicit ask-first gates on destructive/external actions; add explicit stop-condition lines where runs show needless pauses; in unattended/sub-agent runs clarify that the brief sets the task, another agent's text is not user approval, and the worker should report back instead of asking; `flag` prompts that blindly obey untrusted agent/tool warnings).
- **Slow-command timing & reminders** (time long-running `subprocess`/`exec` commands, emit a post-command reminder when warranted instead of treating it as stale narration, and report commands outlasting the 5-minute prompt-cache TTL under H4).
- **Blanket writing-style rules in harness code** (audit under Group P1 writing-style rules rather than duplicating here).
- **Tool-use batching & post-edit lint triggers**.

### Group H3 — Mechanics That Break or Backfire Across Generations

- **Unhandled `stop_reason` (`refusal`, `max_tokens`, `schema_enforcement_failed`, empty reply)**: accepting partial/refusal text as a successful completion silently corrupts pipelines → always check `stop_reason` explicitly; allow a bounded resend on `schema_enforcement_failed` (never pass partial output or score it as a normal answer), **never resend on `refusal`**, rewrite misleading harness refusal messages, and `flag` routes covered by external safety classifiers.
- **Non-JSON-Schema keywords in tool/output schemas** (`nullable`, `x-*`, `json_schema_extra`, `.meta(`): strict structured-output / tool-schema compilers on newer models reject or miscompile non-standard extensions → rewrite `nullable` to standard JSON Schema union types and drop extraneous metadata keywords.
- **Compaction summary `max_tokens` below floor & verbatim exposure**: truncating a compaction summary corrupts session memory → `re-set` summary `max_tokens` to the target's documented minimum (with a whole-summary completeness check before dropping history), and **report any site showing compaction summaries verbatim to end users**.
- **Unpassed or deprecated thinking/effort configs**: e.g., scene specifies `thinking: high` but request builder omits `effort`, or sends deprecated `budget_tokens` / `thinking: disabled` that errors on newer models.
- **Progress timers tied to thinking-text streaming** (`thinking_delta`): frontier models may stream empty/summarized thinking or keepalive frames → `rewrite` idle timers to reset on **every stream event**, `flag` gateways that drop empty SSE events, and `measure` unbounded total wall time.
- **Text appended after `tool_result` with mixed server + client tools**: defer trailing text until no unresolved server/MCP tool calls (`server_tool_use` / `mcp_tool_use`) remain in the turn.
- **Aggressive context editing & live failover** (`clear_tool_uses` dropping still-needed tool results; router/retry/failover moving an in-flight conversation to another model or account): `flag` destructive context pruning and report mid-conversation model/account switches under H4 KV-cache invalidation.
- **Unmeasured caps & low `max_tokens`**: thinking tokens count toward `max_tokens`; never guess a new number in a static audit — report as `measure` (track truncation rate and cost per completed task) and use streaming for long calls.
- **Visible tight token/context countdowns**: showing `"6000 tokens remaining"` causes premature wrap-up; keep hard caps in code as backstops, inform once if compaction is on.
- **Harness reminders stuffed into `tool_result`**: inherits untrusted tool-output framing; use system/turn-scoped messages instead (slow-command reminders follow their own placement contract).
- **Fire-then-poll loops**: replace `sleep` polling with real wait/completion notifications.
- **Prompt-only security**: reachable secrets or actions barred only in prose → move enforcement to code/sandbox/proxy while keeping prose intact.

### Group H4 — Model-Independent Harness Bugs

- **KV-cache invalidators**: dynamic system prompt prefixes (`dynamic_system_mutation`, e.g., `event.system.push` / `system_prompt +=`), partial plugin prefix hooks (`partial_prefix_hook_coverage`: mutating `event.system` in `session.hook("context")` without matching `"compaction"` and `"generate"` hooks, causing prefix divergence and cold re-prefills), unstable tool ordering, mid-session model switching, or history splicing. Verify every prefix/hook change with the **Prompt Cache Hit Rate Regression Check** (≥ 2–3 consecutive turns in the same session, tracking `cache_read / (input + cache_creation + cache_read)` and TTFT; revert immediately on turn 2+ drops).
- **Silent truncation or fake-success errors**: truncated tool outputs without a marker, caught exceptions returning normal text, or empty search results with no explicit empty indicator.
- **Per-line formatting bloat**: repeating full absolute paths or ANSI color codes on every line of large tool outputs.
- **Non-idempotent session-start / resume hooks**: appending to notes (`>>`, `appendFile`) or creating branches/issues on every resume/compaction without checking existence.

---

## 4. The Hard Keep List (Never Auto-Delete)

Even when a pre-scan regex matches, **never propose removing**:

1. **Mechanical safety, security & permission boundaries**: approval gates for destructive/external actions (publishing, deleting data, pushing prod), credential vaults/exclusions, prompt-injection delimiters, read-only guards, runaway cost/loop backstops.
2. **Written completion criteria & external verification**: tests, linters, typecheckers, schema validators, explicit Definition of Done, and single-pass final independent review on high-risk diffs.
3. **Domain context & rationale ("only the author knows")**: audience, product voice, business constraints, non-obvious architecture invariants, and the *why* behind rules.
4. **Fragile exact procedures**: auth flows, release checklists, database migrations, backup/restore scripts.
5. **Working redundancy that agrees**: if two files state the same rule consistently and cause no errors, leave them alone (only flag actual contradictions).
6. **Load-bearing rails for `small-worker` models**: cheap/fast worker prompts keep explicit schemas, short checklists, and strict output rails.
7. **Contractual output & runtime constraints**: strict length caps enforced by downstream code/parsers, reader-need simplicity/accessibility rules, named-default formatting lists, slow-command reminders, user-facing `"plan first"` output formats, and concrete `"what to try before giving up"` lines.
8. **Clean surfaces**: **"an audit that finds nothing should change nothing."** Never manufacture edits to look thorough.
