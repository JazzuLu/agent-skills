# Anti-Pattern Reference & Keep-List Matrix

This reference supplements `SKILL.md` with concrete classification criteria across **both** prompt/instruction surfaces and agent harness code, independent of vendor or model family.

---

## 1. Core Principle: Model-Relative Fit, Not Blind Trimming

A guardrail that was load-bearing on an older or smaller model can become pure tax (or active harm) on a stronger frontier model — **and vice versa**: a lean prompt tuned for a flagship model can collapse on a small/cheap worker model.

Always classify findings against the declared **target tier**:
- **`frontier`**: current flagship reasoning/coding models (e.g., Claude Opus 5.5 / Fable 5.2, GPT-6, Gemini 4 Pro/Neon). Native planning, self-checking, adaptive thinking.
- **`small-worker`**: fast/cheap/small models used as isolated workers. Still benefit from explicit checklists, tight output schemas, and explicit tool-use reminders.
- **`mixed`**: Brain-Hands / orchestrator-worker setups where flagship handles planning/review and cheap models execute scoped sub-tasks. **Audit each surface against the model tier that actually reads it.**

---

## 2. Prompt & Instruction Anti-Patterns (P1–P5)

| ID | Pattern | Why it hurts on `frontier` | Safe action | Keep exception |
| --- | --- | --- | --- | --- |
| **P1** | **Pressure inflation** (`MUST`/`NEVER`/`CRITICAL`/`IMPORTANT` walls, `!!`, generic "be extra careful") | Frontier models follow instructions literally; shouting on everything flattens priority and triggers over-cautious loops. | Dial back to plain imperative + attach the concrete `because`. | Keep calibrated urgency in **routing/trigger metadata** (e.g., skill `description`) and on genuinely irreversible safety gates. |
| **P2** | **Generic verification rituals** ("double-check your work", "re-read every edited file to verify it saved") | Duplicates native self-verification; adds pure token/turn overhead. | Remove generic ritual; replace with **specific completion criteria** or an external deterministic check (tests/lint). | Keep checks targeting silent failures the tool output doesn't report (e.g., "script exits 0 on partial failure; check log"). |
| **P3** | **Dated reasoning scaffolds** (`<scratchpad>`, `think step-by-step`, "write out all reasoning", forced thinking tags) | Redundant on thinking models; wastes output tokens; on some frontier APIs requesting raw reasoning extraction can trigger refusals. | Control depth via API/CLI `effort` / thinking settings, not prose. | Keep when the user-facing deliverable itself is a worked explanation (e.g., tutoring). |
| **P4** | **Over-specified judgment choreography** (rigid `STEP 1..10` for open-ended tasks, long negative-style tic lists without provenance) | Freezes an older model's rigid plan; negative lists can anchor the model toward the unwanted phrase. | State goal, constraints, quality bar, and verification method; restate style positively. | Keep exact step scripts for **fragile/irreversible operations** (migrations, auth, deploys, git publish). |
| **P5** | **Stale facts, conflicts & recency-trap patches** (dead paths/flags, retired model workarounds, contradictory rules across `AGENTS.md`/`SKILL.md`, one-off incident rules) | Forces the model to reconcile contradictions (often defaulting to overly cautious behavior) or follow dead paths. | Verify paths/commands statically; flag contradictions (never silently weaken a safety rule). | Keep documented quirks of **current** environments/tools with provenance. |

---

## 3. Harness Code Anti-Patterns (H1–H6)

| ID | Pattern | Mechanism | Safe action | Keep exception |
| --- | --- | --- | --- | --- |
| **H1** | **Per-step / per-tool-call LLM reviewer** | Adds an extra full-context call on every tool call; explodes cost and vetoes valid intermediate steps. | Move quality checks to **final completion** (deterministic tests first, optional single final grader/review pass). | **Never remove** a dedicated safety/security/permission classifier or policy gate. |
| **H2** | **Mandatory sub-agent delegation for every task** | Forces cold-start context re-reads and lossy handoffs even for 1-file / 10-line edits. | Expose sub-agents as optional tools with clear **when to delegate vs do directly** guidance; keep hard concurrency/depth caps in code. | Keep mandatory isolation when required for **permission confinement**, **KV-cache preservation** (Brain-Hands cost isolation), or **parallel fan-out**. |
| **H3** | **Undersized visible token/step countdowns** | Showing a tight countdown ("6000 tokens left") causes models to wrap up prematurely or abandon remaining tasks. | Remove fake/unenforced countdowns; inform once if compaction is active; size hard backstops from real p99 measurements. | Keep **unenforced-to-model hard caps** in code as runaway backstops (billing/loop protection). |
| **H4** | **History-mutating / cache-hostile harness** | Dynamic timestamps/UUIDs in system prompt, unstable tool ordering, mid-session `tools` mutation, or splicing earlier turns breaks KV prefix caching and preserved thinking blocks. | Keep prefix append-only and deterministic; sort tool definitions stably; isolate secondary models in separate contexts. | One-time run date in first user turn when task requires dates. |
| **H5** | **Over-narrow single-action tools / bloated always-loaded tool catalogs** | 30+ always-loaded schemas tax every turn; overly narrow wrappers cap exploration when a sandboxed shell/code tool fits better. | Defer/lazy-load rarely used tools; merge near-duplicates; document clear boundaries in tool descriptions. | **Keep narrow tools that enforce a security, approval, or permission boundary.** |
| **H6** | **Unmeasured magic constants** (`max_turns`, `max_tokens`, `effort`, `timeout`, compaction trigger carried over from prior models) | Generation shifts change step counts and token usage (thinking counts toward `max_tokens`). | Report as `measure` (not blind deletion); specify exact metric to benchmark (`cost per completed task`, truncation rate, regression rate). | Keep values that already have recorded measurements on the target model. |

---

## 4. The Hard Keep List (Never Auto-Delete)

Even when a pre-scan regex matches, **never propose removing** these items:

1. **Mechanical safety & permission boundaries**: approval gates for destructive/external actions (publishing, deleting data, pushing prod), credential isolation, prompt-injection delimiters, read-only guards, runaway cost/loop backstops.
2. **Written completion criteria & external verification**: unit tests, linters, typecheckers, schema validators, explicit Definition of Done, and single-pass final review gates on high-risk diffs (real-world evidence shows a final independent review catches bugs self-check misses).
3. **Domain context & rationale ("only the author knows")**: audience, product voice, business constraints, non-obvious architecture invariants, and the *reason* behind a rule.
4. **Fragile exact procedures**: auth flows, release checklists, database migrations, backup/restore scripts.
5. **Load-bearing rules for small/weak workers**: if a prompt targets a cheap/fast worker model (`small-worker` tier), keep explicit schemas, short checklists, and deterministic rails.
6. **Clean surfaces**: if an audit finds no real issues, report **"No changes recommended"** — never manufacture edits to look thorough.
