---
name: web-constructor
description: "Use this skill to plan, build, integrate, audit, or refactor complete websites by selecting and combining the most relevant local skills, including frontend design, authentication, SEO, AI search, accessibility, and animation/video."
---

# Web Constructor

Use this skill to turn a web project request into a coordinated implementation plan and execute it across the repository's available specialist skills.

## What this skill is for

1. **Route work** - identify the specialist skill or skills that own each requested web concern.
2. **Combine skills** - establish dependencies and handoffs so specialist guidance produces one coherent implementation.
3. **Build and integrate** - implement the requested experience while preserving existing project conventions.
4. **Audit and review** - verify behavior, quality, accessibility, search readiness, and responsiveness before completion.

Do not use this skill for a narrowly isolated implementation that already has an appropriate specialist skill. Delegate to the specialist and use Web Constructor only when coordination across concerns is needed.

## Map

| Resource | Purpose |
| :--- | :--- |
| `SKILL.md` | Entry point and orchestration workflow |
| [`suggestion.md`](./suggestion.md) | External candidate skills and category routing recommendations |

Read `suggestion.md` before selecting specialist work. It lists candidates from external repositories only. A candidate is not usable until its license, provenance, and compatibility are verified.

## Skill registry

Before planning, search only inside `skills/web-constructor/` for reusable skill assets. Do not load, copy, or depend on `SKILL.md` files from sibling folders in this repository. Treat capability names as routing labels rather than locally installed skills:

| Capability | Use when | Expected handoff |
| :--- | :--- | :--- |
| Frontend Design | Page structure, visual system, component composition, responsive layout, or interaction states are needed | Components and design tokens needed by implementation |
| Sign-in & Authentication | Login, registration, sessions, protected routes, or account management are needed | Auth architecture and route/component requirements |
| SEO | Metadata, canonical URLs, sitemap, structured data, or crawlability are needed | Search-facing configuration and page metadata |
| AI-Search | RAG, semantic search, embeddings, chat retrieval, or AI search pages are needed | Search data flow, retrieval contract, and UI states |
| Accessibility | Keyboard access, screen readers, focus management, contrast, or semantic markup are required | Accessible component behavior and acceptance checks |
| Animation & Video | Motion, transitions, media playback, or video experiences are needed | Motion specifications and fallback behavior |
| Web Scraping | External site data or content extraction is required | Approved data source and extraction contract |

## How to use this skill

1. **Capture the outcome**
   - State the target pages, primary user journey, and expected project stack.
   - Inspect existing files and conventions before proposing additions.
   - Separate confirmed requirements from assumptions.

2. **Discover specialist skills**
   - Search only this skill folder and `suggestion.md` for candidate specialist assets.
   - Do not load or reference skill folders outside `skills/web-constructor/`.
   - Verify an external candidate's license and source files before copying or adapting it.
   - If no verified skill is available, continue with the repository's general engineering patterns and record the gap.

3. **Build a skill graph**
   - Classify each concern as foundation, implementation, or validation.
   - Put dependencies before dependents: architecture and design precede implementation; implementation precedes audit.
   - Use parallel work only when outputs are independent and can be merged safely.

4. **Execute the smallest coherent slice**
   - Start with the project entry point and the primary user journey.
   - Preserve existing framework, component library, styling conventions, and package boundaries.
   - Pass concise contracts between skills, including inputs, outputs, constraints, and acceptance criteria.

5. **Resolve integration conflicts**
   - Prefer established project conventions.
   - Resolve visual, accessibility, and behavior conflicts explicitly rather than hiding them behind component-level fixes.
   - Do not introduce a new dependency until an existing pattern or standard library proves insufficient.

6. **Run final integration review**
   - Verify the complete route flow, responsive states, loading/error states, accessibility basics, and build output.
   - Audit SEO and metadata only for public pages that need them.
   - Run the narrowest relevant tests or build before expanding validation.

## Standard routing

| Request | Recommended sequence |
| :--- | :--- |
| Build a complete marketing or product website | Frontend Design -> implementation -> Accessibility -> SEO -> final audit |
| Add sign-in or protected accounts | Authentication -> Frontend Design -> implementation -> Accessibility -> security review |
| Build AI search or an assistant experience | AI-Search -> Frontend Design -> implementation -> accessibility and error-state review |
| Add motion or video to an existing page | Frontend Design -> Animation & Video -> implementation -> accessibility and performance review |
| Migrate or redesign a public website | Frontend/Design audit -> SEO baseline -> implementation -> Accessibility -> SEO and build verification |
| Build a data-fed website | Source integration -> AI-Search/SEO if relevant -> Frontend Design -> implementation |

The table is a routing default. Adapt it to the project and the skills actually discovered locally.

## Audit checklist

- [ ] Primary workflow is usable from entry to completion.
- [ ] Responsive layout works at narrow and wide viewport sizes.
- [ ] Interactive elements have visible focus and keyboard operation.
- [ ] Images, icons, and media have appropriate alternatives or fallbacks.
- [ ] Forms validate clearly and expose errors accessibly.
- [ ] Loading, empty, error, and permission states are represented.
- [ ] Authentication and protected operations follow least-privilege behavior.
- [ ] Public-page metadata, canonical URL, sitemap/robots data, and structured data are correct when applicable.
- [ ] Motion respects reduced-motion preferences and media does not autoplay unexpectedly.
- [ ] The project builds and relevant tests pass.

## Guardrails

- Do not claim a specialist skill ran unless it was discovered and explicitly loaded.
- Do not load, reuse, or depend on skill folders outside `skills/web-constructor/`.
- Do not copy external skill content unless its repository license permits the intended use and its source attribution is recorded.
- Do not bypass authentication, payment, anti-bot, or authorization controls.
- Do not collect sensitive data unless it is required and handled securely.
- Do not replace existing conventions merely to match a generic design template.
- Do not ship untested animated or media-heavy behavior that blocks core content.
- Do not fetch or copy external assets, content, or code without confirming the license and source requirements.

## Definition of done

The task is complete only when the requested web experience is implemented, specialist concerns are integrated consistently, relevant validation commands pass, and a brief summary identifies which skills were used, which were unavailable, and what remains unverified.