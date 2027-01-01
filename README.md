# re-skills

Skills that have been refined to match your AI needs.

A **skill** is a self-contained Markdown instruction set that teaches an AI agent how to do one kind of job properly — the required depth, the project's conventions, the guardrails, and how to check the work. Point your agent at a skill before it starts, and it stops improvising.

---

## Quick start

1. Browse the [skill index](#skill-index) and pick the skill that matches your task.
2. Open its `SKILL.md` — that file is the entry point and routes to everything else.
3. Give the file to your agent, or drop the folder into your agent's skills directory.

```
Read skills/cyber-security/SKILL.md and follow it for this task: <your task>
```

---

## Skill index

| Skill | What it does | Format | Status |
| :--- | :--- | :--- | :--- |
| [**cyber-security**](skills/cyber-security/SKILL.md) | Roadmap-based cyber security curriculum and working playbook: 12 modules from IT fundamentals to offensive/defensive security, 8 worked examples with real output, and 5 stdlib-only audit tools. | `SKILL.md` + modules, examples, reference, scripts, tests | ✅ Complete |
| [**web-scraping**](skills/web-scraping/SKILL.md) | Production-grade web scraping for agents: tool selection matrix, escalation ladder, rate limiting, proxy strategy, and anti-bot handling. | `SKILL.md` | ✅ Complete |
| [**web-constructor**](skills/web-constructor/SKILL.md) | Web project orchestrator: discovers specialist local skills, builds a dependency-aware skill graph, integrates implementation work, and runs an end-to-end audit. | `SKILL.md` | ✅ Complete |
| [**Code-review**](skills/Code-review) | Code review guidance. | Single file | 🚧 Placeholder |

> Status legend: ✅ complete · 🚧 placeholder (exists, content pending) · 🧪 experimental

---

## Anatomy of a skill

Every skill in this repo follows the same shape. A skill may be a single file or a folder — but when it grows past one screen, it becomes a folder with this layout:

```
skills/<skill-name>/
├── SKILL.md              # REQUIRED — entry point, frontmatter, routing
├── modules/              # optional — ordered teaching units
├── examples/             # optional — worked examples / answer keys
├── reference/            # optional — glossary, cheatsheet, safety rules
├── scripts/              # optional — runnable tooling the skill refers to
└── tests/                # optional — tests proving the scripts work
```

Only `SKILL.md` is mandatory. Add the other folders when the skill actually needs them — an empty `examples/` folder is noise, not structure.

### `SKILL.md` contract

Every `SKILL.md` must open with YAML frontmatter containing exactly these two fields:

```yaml
---
name: skill-name
description: One or two sentences. State WHAT the skill covers and WHEN an agent should load it — the trigger phrases and task types matter more than the topic list.
---
```

The `description` is what an agent sees before opening the file. Write it as a **trigger**, not a table of contents: if the agent cannot tell from the description alone whether this skill applies, the description is wrong.

After the frontmatter, a `SKILL.md` should answer, in this order:

1. **What this skill is for** — the two or three jobs it does, and what to do when the request falls outside them.
2. **How to use it** — the sequence an agent must follow, not a summary of the content.
3. **Map** — a table of the modules/sections so the agent can route without reading everything.
4. **Guardrails** — hard limits, ethics, and what the skill must never do.
5. **Definition of done** — how to tell the job is actually finished.

### Rules that apply to every skill here

- **English for content.** Skill bodies, code, and transcripts are written in English, even when the request that produced them was in another language.
- **Real output only.** Any command transcript in a skill must be copied from an actual run. Never invent hashes, exit codes, or terminal output — verify in a scratch directory first.
- **No unverified claims.** If a skill says a tool does something, that behaviour must be demonstrable.
- **Guardrails are load-bearing.** A skill is guidance, never permission to run destructive commands, exfiltrate data, or bypass confirmations.
- **Self-contained.** A skill must not depend on files outside its own folder.

---

## Adding a new skill

1. **Check it does not exist.** Search the index above first; extend an existing skill rather than adding a near-duplicate.
2. **Create the folder:** `skills/<skill-name>/SKILL.md`. Use lowercase and hyphens (`web-scraping`, not `Web_Scraping`).
3. **Write the frontmatter** with a `description` that reads as a trigger.
4. **Write the body** following the five-part order above.
5. **Add supporting folders** only if the skill needs them.
6. **Verify anything runnable.** If you ship a script, ship a test that proves it works, and record how to run it in the skill's own README or in `SKILL.md`.
7. **Add a row to the [skill index](#skill-index)** — same table, alphabetical or grouped by theme, with an honest status.
8. **Commit** with a message naming the skill: `Add <skill-name> skill: <one-line summary>`.

### Starter template

```markdown
---
name: my-skill
description: What this covers and when an agent should load it.
---

# My Skill

One paragraph on the problem this skill solves.

## What this skill is for

1. **Job one** — what it means in practice.
2. **Job two** — what it means in practice.

If the request is outside these, say so and route back to general work.

## How to use this skill

1. Step one.
2. Step two.

## Map

| Section | Covers |
| :--- | :--- |
| `modules/01-...` | ... |

## Guardrails

- Hard limit one.
- Hard limit two.

## Definition of done

How to tell the job is finished.
```

---

## Repository layout

```
.
├── README.md                     # this file — index and conventions
├── .gitignore                    # keeps .polydev/ and AGENTS.md out of the repo
└── skills/
    ├── cyber-security/           # folder skill: modules, examples, reference, scripts, tests
    ├── web-scraping/             # single-file skill
    └── Code-review               # single-file skill (placeholder)
```

`AGENTS.md` and `.polydev/` are local-only working notes and app config — both are listed in `.gitignore` and never published.

---

## Conventions at a glance

| Topic | Convention |
| :--- | :--- |
| Folder name | lowercase, hyphens: `cyber-security` |
| Entry point | `SKILL.md`, always uppercase |
| Frontmatter | `name` + `description`, both required |
| Naming inside a skill | numbered when order matters: `00-orientation.md`, `01-...` |
| Language | English for all skill content |
| Transcripts | copied from real runs, never written by hand |
| Status | declared in the index table, kept honest |
