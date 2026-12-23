# ADR 0003: Dashboard design system — shadcn language, hand-written in plain CSS

- Status: decided (2026-12-23, from the `interview-me` session; the intent was confirmed
  with an explicit "yes" on 2026-12-23)
- Reference: `docs/intent/dashboard.md` (the operable operator panel — unchanged by this
  decision), `docs/plan/dashboard-redesign.md` (the plan), `docs/spec/07-dashboard.md` §3
  (the rewritten surface), `docs/adr/0002-rootless-docker.md` (the format of an ADR)

## Context

The dashboard was built in phases D and E as a functional surface: Go templates, a token
layer in `static.css`, two page stylesheets, one script. It was deliberately plain — the
header comment of `static.css` called it "plain, compact, one column". It works, it is
accessible, and every invariant of it is pinned by tests.

But it reads like a tool of 2023: a horizontal navigation bar, a stack of tables, a theme
switch in the header, actions as a row of buttons in every table cell. An operator who
uses the dashboard every day sees the density and the noise of that layout, and the
"identity look" of the platform — the thing the product is judged by — is missing.

shadcn/ui is the obvious candidate: it is the design language of the current
operator consoles. But shadcn/ui is not a library that can be installed. It is (a) a
copyable set of React components on Radix primitives and (b) above all a *design
language*: CSS variable tokens, 6–8 px radii, 1 px borders instead of shadows, muted
secondary text, card surfaces, pill badges.

Options:

**A. Keep the plain layout.** Zero risk, zero gain. The identity look stays missing.

**B. React + Tailwind + Vite + shadcn/ui.** The authentic component library with focus
traps, menus and tabs for free. But it introduces a build step, `npm`, a `node_modules`
tree and a second toolchain into a repository that today has exactly one (Go) — and whose
release pipeline signs one static binary per architecture. The CSP would have to change
(the bundler inlines styles, Tailwind's preflight resets the browser defaults), and the
"one binary, no external assets" property of the platform would be gone.

**C. The shadcn language, hand-written in plain CSS and vanilla JavaScript.** The design
language without the React dependency: the tokens, the radii, the borders and the component
vocabulary are reproduced in CSS; the interactive primitives are replaced by their native
browser equivalents.

## Assessment

The decisive question is what the interactive parts cost without a framework. They are
client-side behaviour, not a Go topic:

| shadcn/Radix | native equivalent | what is lost |
|---|---|---|
| dropdown menu (focus trap, typeahead, positioning) | `<details>`/`<summary>` + a small script | the typeahead; the focus trap is not needed for a menu |
| dialog (focus trap, Escape, focus return) | native `<dialog>` + `showModal()` | nothing relevant — the native dialog has the focus trap, Escape and the inert background |
| tabs (roving tabindex, arrow keys) | ARIA `tablist`/`tab`/`tabpanel` + a small script | nothing — this is the documented ARIA pattern |
| toast (viewport positioning, auto-dismiss) | a fixed container + the existing flash mechanism | the viewport collision handling |

So the four interactions are reproducible with roughly 300 lines of vanilla JavaScript —
against a component library that would have cost the build step, the second toolchain and
the strict CSP.

The styling itself is fully reproducible: `html/template` renders class names and nothing
else, and the Go toolchain has no opinion about a design system. The shadcn look is a set
of tokens and rules, not a framework.

The CSP stays exactly as it is: `default-src 'none'; style-src 'self'; script-src 'self';
img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'
https://github.com; connect-src 'self'`. No `'unsafe-inline'`, no external fonts, no CDN,
no inline script or style. A build step would have to break at least the style rule.

## Decision

**Option C — the shadcn language, hand-written.** The dashboard becomes an operator
console in an identity variant: a dark sidebar in *both* themes, a strong indigo/violet
accent, neutral zinc surfaces, 1 px borders instead of shadows, 6–8 px radii, card
surfaces, pill badges.

- **Stack unchanged:** Go templates + hand-written CSS + vanilla JavaScript. No React, no
  Tailwind, no Vite, no npm — not in the repository, not in CI, not in the signed release.
- **Token layer:** the semantic tokens of today (`--bg`, `--surface`, `--text`, `--accent`,
  the status and chart colours) stay — they are pinned by the contrast test — and the
  sidebar tokens (`--sidebar-bg`, `--sidebar-fg`, `--sidebar-muted`, `--sidebar-border`,
  `--sidebar-active-bg`, `--sidebar-active-fg`), the radii (`--radius-sm/md/lg`), the
  shadow tint (`--shadow-color`) and the focus ring (`--ring`) are added. The accent moves
  from blue to indigo. Every colour literal stays inside a token declaration; the three
  blocks (light, dark, system-dark) stay identical and complete; the contrast pairs reach
  WCAG AA.
- **Component layer:** a new `components.css` carries the reusable parts — card, button
  variants, badge, stat, field, table, section title, empty state, key/value list, grid,
  dropdown, dialog, tabs, toast, terminal. The page stylesheets of the old layout are
  removed once no page needs them.
- **Interaction layer:** one script file, one IIFE, no bundler, no inline code. Four new
  modules — dropdown, dialog, tabs, toast — next to the existing polling, menu and
  scroll-region logic.
- **Progressive enhancement, without exception:** every one of the four interactions has a
  working path without JavaScript. The dropdown is a native `<details>`, the dialog has a
  `<noscript>` fallback that renders the same form, the tabs are links whose panels are
  all visible without JavaScript and whose active tab is preselected by the server from
  `?tab=`, and the flash message stays a box in the page when the toast layer is not
  there. The dashboard is fully usable today without JavaScript and stays so.
- **Semantics untouched:** the form field names, the labels, the `_csrf` field, the typed
  name confirmation and the action URLs are taken over unchanged. The redesign changes
  markup and the interaction shell only; the existing tests are the guard rail.

## Consequences

- **The CSP, the release pipeline and the installer are untouched.** The assets stay
  embedded in the binary (`//go:embed assets/...`), the release stays one static binary
  per architecture, the signature and the update path stay as they are. There is no
  `node_modules` to audit, no lockfile to keep current, no second toolchain in CI.
- **The a11y invariants stay pinned.** Skip link, named landmarks, `aria-current="page"`,
  `scope="col"` on every header cell, `class="danger"` on every destructive button,
  focusable scroll regions, the live region for the polled status — plus new assertions
  for the ARIA attributes of the new interactions, `aria-selected`, `role="status"` and the
  keyboard handling of menu, dialog and tabs.
- **The cost is a hand-written interaction layer.** Roughly 300 lines of JavaScript that
  a component library would have written, and that somebody has to maintain: focus
  return, roving tabindex and the toast timer are code we own now. The mitigation is that
  the code is small, readable and covered by the interaction test; the risk of a silent
  regression is lower than the risk of a dependency tree in a signed binary.
- **The design system is a second thing to keep in sync.** The tokens, the component
  classes and the templates must agree; a class name that no stylesheet carries silently
  renders unstyled. The counter-measure is the token test (`TestEveryUsedTokenIsDefined`)
  and the interaction test, plus the rule that a colour only exists as a token.
- **No new platform features.** The data model, the API and the CLI are untouched by this
  decision; the redesign is the surface only.
- **The operator sees a different surface on the next release.** The pages keep their
  content and their actions, only the arrangement changes. The plan delivers it in five
  commits, each revertible on its own and green on its own.
