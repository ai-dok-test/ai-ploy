# Dashboard Redesign — shadcn-Style Identity Look

Planned: 2026-12-23, from the `interview-me` session (intent confirmed with an explicit
"yes" on 2026-12-23).

Basis: `docs/intent/dashboard.md` (the operable operator panel — unchanged by this plan),
`docs/spec/07-dashboard.md` (§3 describes the current surface; it is rewritten by this
plan), `docs/adr/0002-rootless-docker.md` (format of an ADR), the code in
`internal/dashboard/` (templates, assets, tests).

**Status 2026-12-23: implemented** (C1–C5, one commit each, every commit green and
revertible on its own). The implementation followed this plan; the deviations are
recorded in the commit messages and in `docs/spec/07-dashboard.md` §3.1 (the tab
fallback, the class vocabulary and the state of the implementation). No release is
published without the operator's go-ahead.

---

## 0. Decisions of the interview

| Topic | Decision |
|---|---|
| Stack | Go templates + hand-written CSS + vanilla JavaScript. **No** React, Tailwind, Vite, npm or Node — not in the repository, not in CI, not in the signed release. |
| Look | shadcn design language in an identity variant: dark sidebar (in light *and* dark theme), a strong accent (indigo/violet instead of the current blue), neutral zinc surfaces, 1px borders, 8px radii. |
| Interactions | Kebab dropdown for row actions, native `<dialog>` for confirmations, ARIA tabs on the detail pages, flash messages as toasts. |
| Structure | New routes are allowed where they actually help (`?tab=` for deep links). Existing actions, CSRF/Origin, audit trail, field names and typed-name confirmations stay byte-identical. |
| Delivery | Five commits, C1 = design system + shell + overview, then the remaining pages in logical groups. Every commit is revertible and green. |
| Security posture | CSP unchanged: `default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://github.com; connect-src 'self'`. No `'unsafe-inline'`, no external fonts, no CDN, no inline script or style. |

### Why Go is not the limit here

shadcn/ui is not an importable component library. It is (a) a copyable code set of
React components on Radix primitives and (b) above all a *design language*: CSS
variable tokens, 6–8px radii, 1px borders instead of shadows, muted secondary text,
card surfaces, pill badges. That language is fully reproducible in plain CSS, and
`html/template` renders class names and nothing else — the Go toolchain has no say in
the result.

What server-side rendering does not bring is the *interactive* Radix primitives
(dialog with focus trap, select, dropdown menu, tabs, toast). Those are client-side
behaviour, not a Go topic. The equivalents without a framework:

- native `<dialog>` (focus trap, Escape, focus return) — used with a `<noscript>`
  fallback;
- native `<details>`/`<summary>` for menus (works without JavaScript at all);
- hand-written ARIA tabs with roving tabindex;
- the existing flash mechanism as the source of the toasts.

## 1. What is built

### 1.1 Token layer (`internal/dashboard/assets/static.css`)

The existing token names stay (`--bg`, `--surface`, `--surface-2`, `--surface-3`,
`--border`, `--border-strong`, `--text`, `--text-muted`, `--accent`, `--accent-hover`,
`--accent-fg`, `--focus-ring`, `--ok/warn/err/info-bg/fg`, `--pre-bg/fg`, `--chart-*`),
because `theme_test.go` pins them in the contrast pairs. New tokens are added:

| Token | Purpose |
|---|---|
| `--sidebar-bg`, `--sidebar-fg`, `--sidebar-muted`, `--sidebar-border` | the dark sidebar, identical structure in both themes |
| `--sidebar-active-bg`, `--sidebar-active-fg` | the current navigation entry |
| `--radius-sm`, `--radius-md`, `--radius-lg` | 0.375rem / 0.5rem / 0.75rem (shadcn scale) |
| `--shadow-color` | the single shadow tint, used as `box-shadow: 0 1px 2px var(--shadow-color)` |
| `--ring` | the focus ring (replaces `--focus-ring`, which stays as an alias) |

Rules that the tests enforce and that the redesign must respect:

- a colour literal only in a token declaration — never in a rule, a template or Go
  code (`TestColorsOnlyInTokenDeclarations`);
- every used token is declared (`TestEveryUsedTokenIsDefined`);
- the dark block (explicit choice) and the system-dark block are identical and
  complete with respect to the light block (`TestDarkTokenBlocksAreIdenticalAndComplete`);
- the contrast pairs reach WCAG AA: 4.5:1 for text, 3:1 for borders and chart lines
  (`TestTokenContrastMeetsWCAGAA`).

The new pairs added to the contrast test: `sidebar-fg`/`sidebar-bg` 4.5:1,
`sidebar-muted`/`sidebar-bg` 4.5:1, `sidebar-active-fg`/`sidebar-active-bg` 4.5:1,
`accent-fg`/`accent-hover` (already there), `ring`/`surface` 3:1.

The accent moves from blue (`#0b5fd9` / `#5aa2ff`) to indigo/violet
(light `#4f46e5`, dark `#818cf8`); the exact value is fixed in C1 and validated by
the contrast test before it lands.

### 1.2 App shell (`templates/layout.html`, `templates/partials/sidebar.html`)

```
.app                     grid: 16rem sidebar + 1fr content
├── aside.sidebar        brand, host switcher, nav, theme switch, logout
│   └── nav.main#main-nav   (aria-label="Hauptnavigation")
└── .content
    ├── header.top       breadcrumb, menu toggle (narrow viewports)
    ├── main#main        tabindex="-1"
    └── footer.foot
```

The landmarks stay exactly as the current layout renders them, because
`layout_test.go` asserts them: `<a class="skip" href="#main">`,
`<nav class="main" id="main-nav" aria-label="Hauptnavigation">`,
`<main id="main" tabindex="-1">`,
`<button type="button" class="menu-toggle" aria-expanded="false" aria-controls="main-nav" hidden>`.
They only move into the sidebar. From 64rem up the sidebar is fixed; below that it
becomes a drawer opened by the menu button (the same button as today, the same
`aria-controls`).

The theme switch (Hell/Dunkel/System) moves into the footer area of the sidebar as
a segmented control; it stays a plain form POST to `/theme` with CSRF token and
`return_to` — no JavaScript involved.

### 1.3 Component layer (new `internal/dashboard/assets/components.css`)

`.card` (surface, border, radius, optional header/footer), `.btn` with the variants
`primary`, `outline`, `ghost`, `danger`, `.badge` (pill: state, size), `.dropdown`,
`.dialog`, `.tabs`, `.toast`, `.field` (label + control + hint), `.table` (shadcn
table: small uppercase head row, hairline separators, row hover), `.stat`, `.empty-state`,
`.section-title`.

The file is embedded in `assets.go` (`//go:embed assets/...`) **and** added to the
`stylesheets` list of `theme_test.go` — otherwise the token-discipline test does not
see it. The legacy sheets `pages-a.css` and `pages-b.css` stay untouched through C1–C4
and are removed in C5, when no page needs them any more.

### 1.4 Interaction layer (`internal/dashboard/assets/app.js`)

The file stays a single IIFE with no bundler and no inline code. Four new modules
join the existing polling, menu and scroll-region logic:

| Module | Implementation | Without JavaScript |
|---|---|---|
| Dropdown | `<details class="menu"><summary class="menu-trigger">` upgraded with `aria-expanded`, Escape, click-outside, arrow keys, focus return | `<details>` opens natively |
| Dialog | `<dialog class="dialog">` + `showModal()` (focus trap, Escape, focus return) | a `<noscript>` block renders the previous inline form |
| Tabs | ARIA `tablist`/`tab`/`tabpanel`, roving tabindex, arrow keys; the active tab comes from `?tab=` (server side) | all panels are visible, the content is complete |
| Toast | the server-rendered flash box is lifted into a toast container (`position: fixed`, auto-dismiss, close button, `role="status"`, `aria-live="polite"`) | the flash box stays in place |

All four are progressive enhancement: no functionality is lost when JavaScript is
switched off — the dashboard is fully usable today without it and must stay so.

### 1.5 Spec and ADR

- `docs/spec/07-dashboard.md` §3 is rewritten: the sentence "plain, compact, one
  column" falls, the design system (tokens, sidebar, cards, components), the
  interaction patterns and the no-JS fallbacks are pinned instead.
- `docs/adr/0003-dashboard-design-system.md` (new): goal image, token model,
  interaction patterns, the deliberate non-goals (no React, no build step, no CDN)
  and the trade-offs (manual interaction layer, `<details>`/`<noscript>` fallbacks,
  CSP kept strict).

## 2. Commit chain

Every commit: `go vet ./...` exit 0, `go test ./... -count=1` exit 0, the dashboard
E2E suite green, one line in `docs/plan/phase1-fortschritt.md`. Commit messages
follow the repository style (`Dashboard: …`).

### C1 — Design system, shell and overview

The first visible step; the rest of the pages still look as they do.

- `assets/static.css` — token layer, base typography, shell grid, buttons, fields, tables
- `assets/components.css` — new: cards, badges, dropdown, dialog, tabs, toast, stats
- `templates/layout.html` — app shell
- `templates/partials/sidebar.html` — new: brand, host switcher, navigation, theme switch, logout
- `templates/partials/hostswitcher.html` — the sidebar variant of the host switcher
- `assets/app.js` — dropdown, dialog, tabs, toast (polling/menu/scroll logic unchanged)
- `templates/overview.html` — project cards with environment status rows instead of the
  seven-column table; actions in the kebab menu; "Zerstören" in a `<dialog>` with the
  typed-name confirmation
- `assets.go` — embed the new stylesheet
- `theme_test.go` — stylesheet list, new contrast pairs
- `layout_test.go` — new landmark and structure expectations
- `internal/dashboard/interactions_test.go` — new: markup and script structure of the
  four interactions (ARIA attributes, `showModal`, `noscript` fallback, keyboard handling)
- `docs/adr/0003-dashboard-design-system.md`, `docs/spec/07-dashboard.md` §3

### C2 — Project and environment

- `templates/project.html` (112 lines), `templates/environment.html` (179 lines):
  card layout, tabs (overview / logs / metrics / deployment history / actions), actions
  in the dropdown, destructive actions in the dialog.
- The form semantics stay untouched: field names, labels, the `_csrf` field and the
  typed-name confirmation are taken over unchanged, so
  `TestPagesAConfirmationsRequireTypedName` and `TestPagesACSRFAndOriginPerActionClass`
  stay valid without modification.
- `components.css` — the components the two pages need.

### C3 — Production, hosts, logs, metrics, audit

- `templates/production.html` — rollout and rollback as cards
- `templates/hosts.html` — host cards
- `templates/logs.html` — log output as a terminal card
- `templates/metrics.html` — charts in cards, export buttons, history as a table
- `templates/audit.html` — the table becomes a card list
- `components.css` — the components these pages need

### C4 — Setup pages

- `templates/tokens.html`, `templates/mtls.html` — token and certificate cards
- `templates/settings.html` — settings groups as cards; the audited
  `aria-label="{{.Key}}"` inputs and the two scroll regions
  (`tabindex="0" role="region"`) stay exactly as they are
- `templates/settings_pending.html` — confirmation card with the countdown
- `templates/githubapp.html` — registration card

### C5 — Account, authentication, cleanup

- `templates/account.html`, `templates/account-totp.html`
- `templates/login.html`, `templates/login-totp.html`, `templates/login-totp-setup.html`,
  `templates/setup.html`, `templates/error.html` — centred card, CSS-only background
  (no images, the CSP allows none)
- `assets/pages-a.css`, `assets/pages-b.css` — removed (their classes are in
  `static.css`/`components.css` by now)
- `docs/spec/07-dashboard.md` — final comparison with the implementation

## 3. Tests that change with the design

| File | Why |
|---|---|
| `internal/dashboard/layout_test.go` | the landmark expectations change with the shell; `TestTablesAreStructured` counts 20 tables and 8 card tables — the counts change with the card layout and are updated in the same commit; `TestDestructiveButtonsAreMarked` matches the button labels |
| `internal/dashboard/theme_test.go` | `stylesheets` grows by `components.css`; the contrast pairs grow by the sidebar tokens; the token blocks change |
| `internal/dashboard/interactions_test.go` | new: the four interactions |
| `internal/dashboard/pages_a_test.go`, `pages_b_test.go` | only where a template's markup is asserted (settings inputs, metrics SVG without style, scroll regions) |
| `internal/dashboard/security_test.go` | unchanged — the CSP header stays as it is |

The a11y invariants stay pinned: skip link, named landmarks, `aria-current="page"`,
`scope="col"` on every header cell, `class="danger"` on every destructive button,
focusable scroll regions, the live region for the polled status.

## 4. Risks and counter-measures

| Risk | Counter-measure |
|---|---|
| The form semantics break (CSRF/Origin, typed-name confirmation, settings field names) | the redesign changes markup and the interaction shell only; names, labels, `_csrf` and `aria-label` are taken over unchanged. The existing tests are the guard rail |
| A11y regression (focus, screen reader, keyboard) | landmarks, skip link, `scope="col"`, `class="danger"` and focus regions stay; new tests pin the ARIA attributes, `aria-selected`, `role="status"` and the keyboard handling of menu, dialog and tabs |
| Regression without JavaScript | `<details>` menus, `<noscript>` fallback for the dialog, server-side tab preselection, the flash box as the toast source |
| Contrast test / dark block drift | new colours are computed against WCAG AA before they land; the three blocks are kept identical and complete by the test |
| Scope (20 page templates, ≈700 CSS lines, ≈500 JS lines, ≈3,500 lines overall) | split into five commits; each commit is one reviewable, revertible step and runs on its own |
| Release pipeline | untouched: the assets are embedded, `scripts/build-release.sh` and the signature stay as they are — still one Go binary per architecture |

## 5. Verification

1. **Per commit:** `go vet ./...`, `go test ./... -count=1`, `test/e2e/dashboard.sh`
2. **Route matrix:** every page of `navFor`/`crumbsFor` once (including pending, error,
   login), in both themes
3. **Keyboard pass:** skip link → sidebar → menu → dialog → tabs, with
   Tab/Shift+Tab/Enter/Escape/arrows only
4. **Viewport matrix:** 375px (drawer), 768px (tablet), 1440px (sidebar)
5. **No-JS pass:** JavaScript switched off in the browser — menus, confirmations, tabs
   and messages stay usable
6. **Contrast proof:** `TestTokenContrastMeetsWCAGAA` extended by the new pairs

## 6. Effort estimate

C1 ≈ 3–5 h (tokens, shell, components, interactions, overview, tests) · C2 ≈ 1–2 h ·
C3 ≈ 1.5–2.5 h · C4 ≈ 1–2 h · C5 ≈ 1 h plus the cleanup. **Total ≈ 8–12 h** of pure
implementation, without the operator's review time. Feedback and go/no-go per commit.

## 7. Out of scope

React, Tailwind, Vite, real shadcn/ui or Radix components · new platform features
(cluster, roles, Prometheus) · changes to the API or the data model · external fonts,
CDN or images · logo and illustrations · a redesign of the CLI or the agent surface.
