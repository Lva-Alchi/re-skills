# Web Constructor Skill Suggestions

Use this file to select externally sourced specialist skills for a web task. It intentionally excludes every skill outside `skills/web-constructor/`.

## Scope rule

- The only in-project dependency is `skills/web-constructor/`.
- Do not load, invoke, or import skills from sibling folders such as `cyber-security`, `web-scraping`, or `Code-review`.
- External repositories may be referenced only for research and may be copied or adapted only after license verification.
- Keep the repository URL, license file, and attribution beside every adapted skill.
- License status is checked against GitHub metadata and the repository's `LICENSE`/`LICENSE.md` file as of 2027-01-01.

## License and installation catalog

### Frontend Design

| Skill / repository | License | Source | Install |
| :--- | :--- | :--- | :--- |
| **UI UX Pro Max** | MIT | [Repository](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill) · [License](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/LICENSE) | Project install: `uipro init --ai copilot`; global install: `uipro init --ai copilot --global`. The repository recommends `npm install -g ui-ux-pro-max-cli` before project setup. |
| **Impeccable** | Apache-2.0 | [Repository](https://github.com/pbakaus/impeccable) · [License](https://github.com/pbakaus/impeccable/blob/main/LICENSE) | Run `npx impeccable install`, then select the project scope and supported coding tool. |

**Recommendation:** Use `UI UX Pro Max` for broad design-system generation and stack-specific guidance. Use `Impeccable` for critique, audit, responsive checks, motion, and anti-slop review.

### Sign-in & Authentication

| Skill / repository | License | Source | Install |
| :--- | :--- | :--- | :--- |
| **auth-basics** | MIT | [Repository](https://github.com/aruntito/auth-basics) · [License](https://github.com/aruntito/auth-basics/blob/main/LICENSE) | Run `npx skills add aruntito/auth-basics`. |

**Recommendation:** Use `auth-basics` as a guardrail skill. It does not replace framework-specific provider documentation or tested auth libraries.

### SEO

| Skill / repository | License | Source | Install |
| :--- | :--- | :--- | :--- |
| **Claude SEO** | MIT | [Repository](https://github.com/AgriciDaniel/claude-seo) · [License](https://github.com/AgriciDaniel/claude-seo/blob/main/LICENSE) | Claude Code: `/plugin marketplace add AgriciDaniel/claude-seo` followed by `/plugin install claude-seo@agricidaniel-claude-seo`. Windows can use `install.ps1`; manual installation must copy the repository's `skills/` assets without adding sibling repository skills. |

**Recommendation:** Use `Claude SEO` for technical SEO, schema, crawlability, AI search visibility, and prioritized audits.

### AI Search

| Skill / repository | License | Source | Install |
| :--- | :--- | :--- | :--- |
| **Claude SEO** - GEO/AI search commands | MIT | [Repository](https://github.com/AgriciDaniel/claude-seo) · [License](https://github.com/AgriciDaniel/claude-seo/blob/main/LICENSE) | Same install as the SEO entry: marketplace plugin for Claude Code or the repository's manual installer. Use only the GEO/AEO skills needed for the project. |

**Recommendation:** Use Claude SEO for answer-engine readiness and GEO/AEO auditing. It is not a general RAG or vector-retrieval implementation skill; a separate candidate is required for embedding/retrieval architecture.

### Accessibility

| Skill / repository | License | Source | Install |
| :--- | :--- | :--- | :--- |
| **ACCESSIBILITY.md** | MIT | [Repository](https://github.com/KreerC/ACCESSIBILITY.md) · [License](https://github.com/KreerC/ACCESSIBILITY.md/blob/main/LICENSE.md) | Official repository instruction: ask the agent to install the repository globally. Before copying, inspect and copy only the relevant `accessibility/` or `accessibility-testing/` skill folders into `skills/web-constructor/`. |
| **Impeccable** - audit and accessibility review | Apache-2.0 | [Repository](https://github.com/pbakaus/impeccable) · [License](https://github.com/pbakaus/impeccable/blob/main/LICENSE) | Run `npx impeccable install`, then use its `audit` workflow for accessibility and responsive findings. |

**Recommendation:** Use `ACCESSIBILITY.md` for foundational guidance and `Impeccable` as an automated review companion.

### Animation

| Skill / repository | License | Source | Install |
| :--- | :--- | :--- | :--- |
| **Skills for Designers and Engineers** | MIT | [Repository](https://github.com/emilkowalski/skills) · [License](https://github.com/emilkowalski/skills/blob/main/LICENSE) | Run `npx skills@latest add emilkowalski/skills`. Claude Code plugin alternative: `/plugin marketplace add emilkowalski/skills` followed by `/plugin install emil@emilkowalski`. |
| **motion-ref-skill** | MIT | [Repository](https://github.com/joepUI/motion-ref-skill) · [License](https://github.com/joepUI/motion-ref-skill/blob/main/LICENSE) | Run `npx skills add https://github.com/joepUI/motion-ref-skill`, or clone it to `~/.claude/skills/motion-ref-skill` for manual Claude Code installation. |

**Recommendation:** Use Emil Kowalski's skill for broader UI taste and animation quality. Use `motion-ref-skill` for 119 motion patterns and implementation reference.

### Animation & Video

| Skill / repository | License | Source | Install |
| :--- | :--- | :--- | :--- |
| **video-use** | MIT | [Repository](https://github.com/browser-use/video-use) · [License](https://github.com/browser-use/video-use/blob/main/LICENSE) | Clone `https://github.com/browser-use/video-use`, run `uv sync`, install `ffmpeg`, then symlink the repository into `~/.claude/skills/video-use` or `~/.codex/skills/video-use`. Set its ElevenLabs key only when using transcription features. |

**Recommendation:** Use `video-use` for editing existing footage and generating final video assets. It is not the preferred skill for in-browser CSS/JS motion.

### Web Testing

No external candidate has completed license and quality verification yet. Use project-native test tooling until a candidate with a verified open-source license is selected.

### Web Performance

No external candidate has completed license and quality verification yet. Use framework-native build analysis and browser tooling until a candidate with a verified open-source license is selected.

### Content & Copy

No external candidate has completed license and quality verification yet. Use project-native content conventions until a candidate with a verified open-source license is selected.

## Routing rules

1. Search only within `skills/web-constructor/` before assigning work to a category.
2. Do not load or reference `SKILL.md` files from sibling folders in this repository.
3. External candidate skills are references until their license and source files are verified.
4. MIT and Apache-2.0 allow reuse and modification, but copied files must retain copyright and license notices. Apache-2.0 also requires clear notices for changed files.
5. If a category has no accepted external skill, use the project's established conventions and state that the specialist skill is unavailable.
6. Do not invent a result from an unavailable specialist skill.
7. Prefer the narrowest accepted skill for a single concern. Load Web Constructor only when multiple concerns must be coordinated.

## Recommended combinations

| Project request | Skill sequence |
| :--- | :--- |
| Complete marketing website | `UI UX Pro Max` -> `ACCESSIBILITY.md` -> `Claude SEO` -> project-native testing |
| Public dashboard | `UI UX Pro Max` -> `auth-basics` -> `Impeccable` -> project-native testing |
| AI visibility website | `Claude SEO` -> `UI UX Pro Max` -> `ACCESSIBILITY.md` |
| Interactive video experience | `video-use` -> `UI UX Pro Max` -> `ACCESSIBILITY.md` -> project-native performance testing |
| Animated interface | `emilkowalski/skills` -> `motion-ref-skill` -> `Impeccable` |
| Secure account area | `auth-basics` -> `UI UX Pro Max` -> `Impeccable` -> project-native testing |

These sequences are defaults, not fixed requirements. Confirm every install and license again before copying or shipping adapted skill content.