---
name: design-system-intelpulse
description: Implementation-ready design rules for the IntelPulse SIEM console and site (tokens, component states, chart forms, and accessibility gates). Use when creating or changing any UI in web/.
---

<!-- Authored to the TypeUI skill blueprint (github.com/rodgersgitau/type-ui,
     registry: github.com/bergside/awesome-design-skills, MIT), taking the
     `enterprise` skill as the starting point: dark cloud-platform surfaces,
     modular grid, strong data hierarchy. Values below are this project's own
     and are validated in-repo, not inherited. -->
<!-- TYPEUI_SH_MANAGED_START -->

# IntelPulse Design System

## Mission
IntelPulse is a SIEM's console that an analyst looks at for a whole shift. The
interface must make the evidence behind an alert findable in seconds, stay
readable at 03:00, and never let decoration compete with data.

## Brand
- Product: IntelPulse, a small SIEM that shows its working
- Audience: SOC analysts and blue-team engineers, keyboard-first, high alert volume
- Surface: a full-window console and a site in front of it, static files, the same
  on GitHub Pages (the engine in the page) and on a server (the API)

## Style Foundations
- Visual style: light first, paper on a cool ground, one hot accent; dark is a
  room of its own and not an inversion. Hairline borders; shadows only under
  things that float
- Typography: Outfit for interface, JetBrains Mono **only** for machine data
  (addresses, hashes, log lines, figures in columns)
- Radii: `--r-sm` 10 inside panels, `--r` 16, `--r-lg` 22, `--r-full`
- Motion: `--t-fast` 140ms, `--t` 240ms, `--t-slow` 620ms, one easing (`--ease`)
- Tokens live at the top of `web/assets/suite.css`, and nowhere else. `console.css`
  and `site.css` **must not** carry a colour of their own
- Surfaces `--paper`, `--ground`, `--ground-2`; lines `--line`, `--line-2`;
  text `--ink`, `--ink-2`, `--ink-3`, every one 4.5:1 on every surface

### Three flames, three jobs
- `--flame` is the brand: rules, glows, marks, icons. White on it is 3.18:1, so
  text **must not** sit on it or be set in it
- `--flame-ink` is what white text sits on (4.54:1): buttons, counts
- `--flame-ink-2` is text in the accent: links, warnings, high severity
- Azure works the same way: `--azure` for marks, `--azure-ink` for text

### Validated data-visualisation colour
- The evidence ramp `--ramp-1` to `--ramp-5` is one azure hue, because flame owns
  the severe end and more evidence is not worse news. `--ramp-5` is always the
  strongest. `tokens.test.mjs` recomputes the gate: lightness rises by OKLab
  0.06 or more a step, the light end is 2:1 on card and page, one hue
- Severity as text and badges is `--sev-critical`, `--sev-high`, `--sev-medium`,
  `--sev-low`, `--sev-info`, `--sev-ok`, each 4.5:1 on the card, the page **and** its own
  wash. The wash is the one that gets missed
- A level as a small mark in a chart is `--lv-critical` to `--lv-rest`, checked for
  every pair with and without red-green blindness; ATT&CK coverage is `--cov-1`
  to `--cov-5`
- Severity **must not** be encoded by colour alone: it carries a glyph
  (▲ critical, ◆ high, ■ medium, ● low, ▬ informational, ✓ allowlisted) **and** the word
- **Recompute, never recolour.** Change a value and let the guard judge it

### Headings
- The view's title is its `h1`, a panel's title `h2`, a section inside a detail
  `h3`. A rank is for the outline; the size is set by the class

## Accessibility
- Target: WCAG 2.2 AA, keyboard-first.
- Every interactive element **must** have a visible `:focus-visible` ring
  (2px `--flame`, 2px offset). Never remove an outline without a replacement.
- Icon-only controls **must** carry `aria-label`; decorative glyphs **must**
  carry `aria-hidden="true"`.
- Overlays **must** use `role="dialog"` + `aria-modal`, trap focus, close on
  Escape, and return focus to the trigger.
- Disclosures **must** expose `aria-expanded`; async status **must** land in an
  `aria-live="polite"` region; in-flight controls **must** set `aria-busy`.
- Controls **must** clear 44×44px under `@media (pointer: coarse)`.
- `prefers-reduced-motion: reduce` **must** disable animation, not just shorten it.
- `forced-colors: active` **must** keep meaning: any fill that carries meaning
  gains an outline, focus uses `Highlight`.
- There **must** be no horizontal overflow from 320 to 1920px.

## Writing Tone
Concise, operational, second person where it helps. Name the fix in an error.
Say what a number means, not how impressive it is. No exclamation marks.

## Rules: Do
- Use semantic tokens.
  *Don't:* `color: #f43f5e` in a component; use `var(--sev-critical)`.
- Define every state a control can be in: default, hover, focus-visible, active,
  disabled, loading, error.
  *Don't:* an input that only styles `:focus` and shows failures in a toast.
- Put errors next to the field, set `aria-invalid`, and move focus there.
  *Don't:* a red toast that disappears before the analyst reads it.
- Pick the chart form from the data's job: one number → hero figure; magnitude
  by category → one-hue bars; a single ratio → meter; relationships → graph.
  *Don't:* a donut for coverage, a gauge for a score, or two y-axes.
- Ship a table view beside any chart.
  *Don't:* a canvas an assistive-tech user cannot read.
- Make destructive actions reversible.
  *Don't:* a confirm dialog for clearing a text box; offer undo instead.
- Reserve monospace for machine data.
  *Don't:* monospaced body copy because it "looks technical".
- State the data's provenance on screen (demo vs live) wherever a verdict shows.
  *Don't:* present sample data in a way that could be read as vendor output.

## Rules: Don't
- Do not encode severity, status or any meaning through colour alone.
- Do not animate anything but `transform` and `opacity`; never `transition: all`.
- Do not use drop shadows for depth on static surfaces; use a border + inset.
- Do not introduce a spacing or type value outside the scale.
- Do not render provider- or log-derived text without escaping it, or a
  provider-supplied URL without an `http(s)` scheme check.
- Do not let a sticky bar cover a scroll target; set `scroll-margin-top`.
- Do not add a dependency to the dashboard; it ships as static files.

## Expected Behavior
- Foundations first, then components, then copy.
- When aesthetics and accessibility conflict, accessibility wins and the
  trade-off is written down.
- Prefer one honest number with its evidence over a denser screen.

## Guideline Authoring Workflow
1. Restate the design intent in one sentence.
2. Define tokens and constraints before components.
3. Specify anatomy, variants, states and interaction per component.
4. Add testable accessibility acceptance criteria.
5. Add anti-patterns and migration notes.
6. End with a QA checklist that runs in review.

## Required Output Structure
Context and goals · design tokens and foundations · component rules (anatomy,
variants, states, responsive behaviour) · accessibility acceptance criteria ·
content and tone with examples · anti-patterns · QA checklist.

## Component Rule Expectations
- Keyboard, pointer and touch behaviour **must** all be specified.
- Spacing, type and colour **must** be named as tokens.
- Long labels, overflow, empty and loading states **must** be handled; a card
  holds a 64-character hash without breaking the grid.
- Lists **should** page at 25 items rather than render unbounded DOM.

## Quality Gates
Run before calling any UI change done:
- [ ] `make test-web`: engine parity and the design guards.
- [ ] `make test-ui`: every browser suite, all green.
- [ ] Every new rule anchors to a token, a threshold or an example.
- [ ] Every new control has all seven states.
- [ ] Keyboard-only pass: reach every action, escape every overlay.
- [ ] Both themes reviewed on the same screen, not just dark.
- [ ] axe-core finds nothing (`devices.spec.mjs`), on every view and in both themes.
- [ ] Screenshot at 390px and 1440px; no horizontal scrollbar.

## Example Constraint Language
- "must" = non-negotiable; "should" = recommendation.
- Anchor to numbers: "44×44px", "≥2:1 against the surface", "180ms".
- Pair every do-rule with a concrete don't-example, as above.

<!-- TYPEUI_SH_MANAGED_END -->
