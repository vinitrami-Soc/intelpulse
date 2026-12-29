# Design system

IntelPulse is a tool people stare at for eight hours. The interface is built
for that: dense, keyboard-first, quiet by default, and loud only where the data
is actually alarming.

The reference points are the tools analysts already keep open: Linear and Raycast
for the command surface, Sentinel and Datadog for severity semantics and data
density. The interface uses no framework and no build step, because the whole
dashboard has to serve identically from GitHub Pages, nginx or
`python -m http.server`.

---

## Colour, computed rather than chosen

The data-visualisation colours are validated with a script, not an eye. The
evidence ramp passes the full ordinal gate on **both** surfaces: monotone
lightness, ≥0.06 step gaps, light end ≥2:1 against its surface, single hue:

```
light  #74b1e2 #4a98d1 #1a7fbe #00669e #004e7c   on #ffffff   ALL PASS
dark   #006095 #127ab9 #4595d0 #6fb0e3 #9acbf3   on #15181d   ALL PASS
```

In both themes `--ramp-5` is the *strongest* signal, so "more" reads as more in
dark mode (lighter) and in light mode (darker) without the chart code caring
which theme is live.

### Severity is not a palette problem

SOC semantics force red → orange → amber to sit next to each other, and no
honest stepping gets orange and amber past the normal-vision separation floor
while "red still means critical". Rather than pretend otherwise, severity is
encoded three times over:

| Channel | How |
| --- | --- |
| Hue | critical ink · high flame · medium neutral · low azure · informational muted, the console's severity pills |
| Glyph | ▲ critical · ◆ high · ■ medium · ● low · ▬ informational · ✓ allowlisted |
| Text | every badge spells the verdict out |

A verdict badge looks the same wherever it appears:
- the overview's severity bar;
- the workbench's KPI cards and indicators;
- the case history;
- the campaign graph's cluster table.

The investigation graph's gauges keep the validated severity hues, because a
ring has no room for a word; the glyph and the verdict sit under every ring.

No chart fill carries severity alone. The alert chart stacks severities in the
same four colours with a legend and a tooltip, and its table is one press away.
The evidence bars and the ATT&CK coverage use the single-hue ramp.

There are two flames. `#fe5729` is the brand's and carries fills and rules;
white on it is 3.18:1, fine for a bar and not for a label. Anything with text
on it, and any text in the accent, uses `#d93d15` (4.54:1).

## The forms, chosen by the data's job

| What the reader needs | Form | Not |
| --- | --- | --- |
| The one number the case turns on | **Hero figure**, 52px, same sans as everything else | A gauge or donut |
| Why that number | **Horizontal bars**, one hue, sorted by weighted contribution, direct-labelled | A radar chart |
| How much to trust it | **Meter**: fill carries state, track is a lighter step of the same ramp | A second number pretending to be a score |
| Which sources answered | **One cell per provider**, labelled on hover | A donut of "coverage %" |
| The relationships | **Node graph**, SVG drawn in the page: indicators as score gauges, entities as pills, the pairs listed underneath | A table of pairs on its own |

Every chart ships a table view (`Show table`): the WCAG-clean equivalent, not
an afterthought.

## Type

Inter for the interface; **JetBrains Mono only for machine data**: indicators,
hashes, log lines, numbers in columns. That split is what lets an analyst find
the evidence without reading it: if it is monospaced, a machine said it.
`tabular-nums` on columns, proportional figures on the hero.

## Space and elevation

A dense scale (4 / 8 / 12 / 16 / 24 / 32). Depth comes from a hairline border
plus a 1px inset highlight, not a drop shadow. The only real shadow in the
system belongs to things that genuinely float: the scoring dialog, the graph
readout, the toast, the assistant.

## Motion

| Token | Duration | Use |
| --- | --- | --- |
| `--t-micro` | 110ms | hovers, presses, state flips |
| `--t-base` | 180ms | panels, theme swap, overlays in |
| `--t-slow` | 280ms | bars growing, cards rising |

Entrances use `cubic-bezier(.16, 1, .3, 1)`; exits leave faster. Only
`transform` and `opacity` are animated. The hero figure counts up because the
eye follows a rise and lands on the number. Under
`prefers-reduced-motion`, which the whole system honours in one rule, it does
not count at all.

## Interaction model

Every view has an address (`#/console/alerts/36`, `#/console/search?q=user:alice`)
that can go into a ticket, a bookmark or a message, and Back does what it says.

| Key | Action |
| --- | --- |
| `Ctrl K` / `⌘ K` | Search from anywhere: events, people, hosts, rules, views |
| `/` | The filter of the view you are in |
| `J`, `K` | The next and the previous alert or case |
| `Ctrl ↵` / `⌘ ↵` | Run triage, from anywhere in the workbench |
| `Tab`, then `Enter` | Reach a graph node and open it |
| `Esc` | Close what is open; focus goes back where it was |

## Accessibility

Skip link; one `h1` and hierarchical headings; `aria-label` on every icon-only
button and `aria-hidden` on decorative glyphs; `role="dialog"`/`aria-modal` on
overlays with focus return; `aria-expanded` on disclosures; an `aria-live`
region for toasts; visible `:focus-visible` rings everywhere; `touch-action:
manipulation` and deliberate tap-highlight; `overscroll-behavior: contain` in
scrollable overlays; safe-area insets on the shell. Verified at 390 / 768 /
1024 / 1440px with zero horizontal overflow.

Destructive actions are reversible rather than confirmed: **Clear** offers an
undo right under the box instead of a dialog an analyst has to dismiss
mid-shift.

## The rules are machine-readable, and enforced

The design system is not only written down for people. It also ships as an agent
skill at [`.claude/skills/design-system-intelpulse/SKILL.md`](../.claude/skills/design-system-intelpulse/SKILL.md),
authored to the [TypeUI](https://github.com/rodgersgitau/type-ui) skill
blueprint with the `enterprise` skill from
[awesome-design-skills](https://github.com/bergside/awesome-design-skills) (MIT)
as the starting point: dark cloud-platform surfaces, modular grid, strong data
hierarchy. The token values, chart rules and severity encoding are this
project's own and are validated here, not inherited.

That format matters because the next change to this UI will probably be made by
an agent. `SKILL.md` states each rule as **must** or **should**, anchors every
one to a token or a threshold, and pairs each do-rule with a concrete
don't-example, so "use semantic tokens" is not advice, it is a constraint.

A rule nothing can fail is decoration, so the checkable ones have guards in
`web/tests/tokens.test.mjs`:

| Rule | Guard |
| --- | --- |
| Colour lives in tokens | no raw hex in the workbench and graph rules of `suite.css`, or in component JS |
| Text can be read | every ink on every surface at 4.5:1, both themes, computed; no text in a flame meant for fills |
| Data colours hold their gate | the ramp and the severities are recomputed on every run |
| Nothing reads a token that is not there | every `var(--x)` in `suite.css` without a fallback names a defined property |
| Both themes are complete | every `--ramp-1..5` and every `--sev-*` defined in each theme |
| Only `transform`/`opacity` animate | keyframe bodies parsed by brace matching; `transition: all` banned |
| Motion, contrast and touch are handled | `prefers-reduced-motion`, `forced-colors`, `pointer: coarse` blocks must exist |
| Focus is never removed silently | any `outline: none` must sit with a visible replacement in the same rule |
| The skill and the code agree | every token `SKILL.md` names must exist in `suite.css` |

The browser suite covers what only a browser can answer: 44px touch targets on
a coarse pointer, meaning surviving `forced-colors: active`, inline field
errors taking focus, `aria-busy` during a run.

Writing those guards immediately caught three of my own violations (`#fff` on
the wordmark, hard-coded hexes in the console banner and the `theme-color`
meta) and one bug in the guard itself, where a newline-anchored regex swallowed
the rules after a single-line `@keyframes` and reported a violation that did
not exist.

## The console, a window to work in

![The overview](screenshots/overview.png)

A marketing page wants attention; a tool wants to get out of the way. The console takes the whole
window: a rail with every pane in view (no accordions), a bar across the top that stays, and the pane.
`web/assets/console.css` holds it, built from `suite.css`'s tokens and with no colour of its own, which a
guard checks.

- **A list beside its detail** for alerts, rules and entities, because the work is going from one to the
  next. Under 1,100 px it is one at a time. Everything open is in the address.
- **The keyboard first**: `Ctrl K` anywhere, `/` for the pane's own filter, `J` and `K` through a list.
- **A level is one colour wherever it is drawn**: critical in ink, high in flame, medium in slate, low in
  azure. Every pair was measured, for full colour vision (19 OKLab or more apart) and for red-green
  blindness (13 or more). A label, a glyph or a legend is always beside it.
- **More events is not bad news**, so the volume chart is azure and grey and its change has no colour.
- **Charts are read three ways**: a tooltip under the pointer, the arrow keys, and the same numbers as a
  table underneath.
- **Text from a log is somebody else's.** It is escaped where it is drawn, never becomes a link, and a
  spreadsheet export cannot start a formula.

## The front page

It has one job: let someone who has never heard of the product see it catch an attack, in the first screen
and without signing up for anything.

- **The hero is the product.** `siem-engine.js` parses made-up log lines in the page and runs the real
  detections over them. The alerts and the risk beside the lines are what it returned. Five attacks can be
  picked, it can be paused, and with reduced motion it draws the end of the story and stays still.
- **Every number on the page is counted** from the content the engine loaded: formats, detections,
  techniques. A test compares the page with the engine.
- **The light sky, the glass and the one hot accent** came from a set of reference shots of a light security
  site. Their composition was taken, and nobody's wordmark, copy or claims.
- **The page is a page and the console a tool**, so each has its own stylesheet (`site.css`, `console.css`)
  over the same tokens (`suite.css`).

### Phones and tablets

<p align="center">
  <img src="screenshots/phone-overview.png" width="30%" alt="The overview on a phone, dark">
  <img src="screenshots/phone-alert.png" width="30%" alt="An alert on a phone">
  <img src="screenshots/phone-case.png" width="30%" alt="A case on a phone, dark">
</p>

- **One thing at a time.** Below 1,100 px a list and its detail take turns, with the way back at the top.
- **Two drawers.** The site's navigation and the console's rail slide in, and close on a tap outside, on
  `Escape`, after a choice, or when the window widens.
- **44 px on coarse pointers**, for every control, the ones that look like text included.
- **Overflow is not the only way to lose something.** The console once reported no horizontal overflow on a
  phone while its whole main column was clipped off the screen, so `mobile.spec.mjs` checks that the content
  covers the screen, not only that nothing scrolls sideways.

### The assistant, and what it is not

The panel behind the button in the corner has no model behind it. It matches the question against topics
compiled into the page, and for questions about the data ("what is critical?", "who is most at risk?") it asks
the same API the console does and says what came back.

- **It does not guess.** Below its threshold it says it has no answer and names the topics it does have.
- **Its facts are the code's facts.** Weights, bands and limits in its answers are checked against
  `backend/app` by `mobile.spec.mjs`.
- **It encodes what you type**, since a panel that echoes a question is an injection surface like any other.

### Every control does something

`web/tests/suite.spec.mjs` finds every visible button and link on the front page and in the console, presses
each one, and fails if any leaves the page unchanged. The first run found fifteen that did nothing.

## Investigation graph

"How they relate" draws one case. Every indicator is a gauge: the ring fills
to its score in the verdict's colour, the number sits inside it, and the
verdict's glyph and word sit under the value, so severity is never the ring's
colour alone. Everything an indicator points at is a pill with a kind icon,
coloured from the campaign graph's validated set (malware or actor,
infrastructure, related indicator) or neutral for reports and CVEs. A link is
solid when the source was at least 70% sure of it and dashed below that.

* **Focus, not decoration.** Hovering or tabbing to a node lights it, its
  links and its neighbours, dims the rest to a fifth, and opens a readout in
  whichever corner of the stage covers least of what is lit. A link names
  itself only while its node is in focus, and only when the visible stretch
  of the link has room for the name; the readout names every link either way.
* **Motion that means something, once.** A new case enters indicator first,
  then outward by distance; a critical indicator pulses three times and
  stops. A theme flip does not replay it, and `prefers-reduced-motion` draws
  it still. Only `transform` and `opacity` animate.
* **Text from providers stays text.** The readout is built with
  `textContent`; the markup uses `esc()`. A browser test hands the graph an
  `<img>` for a label and a `<script>` for a link name.
* **Only what acts takes focus.** Indicator gauges are the tab stops (a 54px
  target), because Enter opens their evidence. A domain a source merely
  mentioned used to be focusable and did nothing.

## Campaign graph

The campaign graph draws the workspace's indicators by the malware family or
campaign the sources tied them to: a radial graph, a first-seen timeline, a
legend and a table with the same content.

Notes from building it:

* **Labels radiate, they do not stack.** Each cluster's label sits on the side
  away from the hub with `text-anchor` flipped, then a pass pushes any two
  labels within 26px apart. Without it, "SampleStealer" and "SampleRAT" printed
  on top of each other.
* **Spheres are two circles and a gradient**, not an image: a blurred colour
  disc for the glow, a thin ring, then a radial gradient with its highlight
  offset to 34%/28% so the light reads as coming from one place.
* **Cross-links carry the point.** Hub-to-cluster edges alone make a star;
  the dashed violet edges between clusters are what show two families sharing
  infrastructure, which is the reason to look at a graph at all.
* **The year filter is cumulative**, and the page opens on the full graph
  rather than an empty slice, because a view that starts empty shows nothing.
* **Every figure beside it is counted** from the clusters in view.
* **Labels are drawn last, on their own layer**, with a halo in the page's
  ground colour and `pointer-events: none`, so a later node never paints over
  an earlier label and a label never steals a click from a node.

## How the interface is tested

Each file drives a real Chromium.

| Suite | What it holds |
| --- | --- |
| `siem.spec.mjs` | The console's detection side: overview, alerts, search, rules, coverage, entities, log sources, the palette, an attack launched and caught |
| `ui.spec.mjs` | The workbench and both graphs: evidence, the scoring dialog, keyboard and pointer, what changed since last time |
| `suite.spec.mjs` | The front page, routing, themes, the public pages, and the press-everything sweep |
| `mobile.spec.mjs` | Phones and tablets across six viewports, touch targets, drawers, the assistant's facts |
| `security.spec.mjs` | Hostile input in every field, a hostile API, poisoned storage, the CSP |
| `server.spec.mjs` | A new server from the setup code to sign-out |

## Why no framework

Static files, no build step, no `node_modules`, no supply chain. A reviewer
clones the repo and opens `web/index.html`. The trade-off is that the demo's
engine exists twice, in Python and in JavaScript. Log formats, rules and
ATT&CK are data files both read, and fixtures written by the Python side
(`backend/tests/fixtures`) hold the JavaScript to the same answers.
