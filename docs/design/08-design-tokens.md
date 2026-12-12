# 08. Design tokens

Status: draft. Files: `design/tokens.css`, `design/prototypes/tokens-showcase.html`.

## Purpose and audience

One set of CSS custom properties for every screen, overridable per tenant (I-72). Every colour pair used for text meets WCAG 2.2 AA in light and dark themes (I-70). Fonts are self-hosted tenant tokens, never third-party (ADR-014).

## How ratios were checked

The tables use WCAG relative luminance. Normal text needs 4.5:1. Large text and non-text controls need 3:1 (WCAG 1.4.3 and 1.4.11).

## Theme switching

- Light is the default in `:root`.
- Dark applies under `prefers-color-scheme: dark` unless `html[data-theme="light"]`.
- `html[data-theme="dark"]` forces dark. Security and the signed-in app use the account’s saved theme. Other auth pages follow the device.

## Colour tokens

| Token | Light | Dark | Use and measured ratio |
| --- | --- | --- | --- |
| `--color-brand` | #2563EB | #3B82F6 | Button fills. On surface-0, 5.17:1 light and 5.41:1 dark. |
| `--color-brand-hover` | #1D4ED8 | #60A5FA | Text on a hovered button measures 6.70:1 light and 7.02:1 dark. |
| `--color-brand-text` | #1E40AF | #93C5FD | Link text. On surface-1, 8.36:1 light and 10.46:1 dark. |
| `--color-on-brand` | #FFFFFF | #0F172A | Button text. On brand, 5.17:1 light and 4.85:1 dark. |
| `--color-surface-0` | #FFFFFF | #09090B | Page |
| `--color-surface-1` | #FAFAFA | #111113 | Cards, header, sidebar |
| `--color-surface-2` | #EEF1F4 | #1D232B | Table heads, insets, the current navigation row |
| `--color-surface-3` | #D8DEE4 | #313943 | Borders, dividers. Decorative only. |
| `--color-border-strong` | #848D97 | #6E7781 | Form control borders. On surface-0, 3.37:1 light and 4.38:1 dark. |
| `--color-text-1` | #1D2329 | #E7ECF1 | Body text. On surface-0, 15.85:1 light and 16.74:1 dark. |
| `--color-text-2` | #3E4751 | #C3CAD2 | Secondary text. On surface-0, 9.44:1 light and 12.03:1 dark. |
| `--color-text-3` | #5D6773 | #949DA8 | Muted text. On surface-2, 5.07:1 light and 5.76:1 dark. |
| `--color-danger` | #B91C1C | #F87171 | Text on a danger button measures 6.47:1 light and 6.45:1 dark. |
| `--color-focus` | #2563EB | #60A5FA | Focus outline. On surface-0, 5.17:1 light and 7.83:1 dark. |

## State colour pairs

Each state has a background, a border and a text colour. Text is measured on its own background and on surface-0.

| State | Light bg / border / text | Light ratio | Dark bg / border / text | Dark ratio |
| --- | --- | --- | --- | --- |
| Success | #F0FDF4 / #86EFAC / #15803D | 4.79:1 on bg, 5.02:1 on surface-0 | #052E16 / #15803D / #4ADE80 | 8.55:1 on bg, 11.42:1 on surface-0 |
| Warning | #FFFBEB / #FCD34D / #B45309 | 4.84:1 on bg, 5.02:1 on surface-0 | #422006 / #B45309 / #FCD34D | 10.11:1 on bg, 13.80:1 on surface-0 |
| Error | #FEF2F2 / #FCA5A5 / #B91C1C | 5.91:1 on bg, 6.47:1 on surface-0 | #450A0A / #B91C1C / #F87171 | 5.84:1 on bg, 7.19:1 on surface-0 |
| Info | #EFF6FF / #93C5FD / #1D4ED8 | 6.16:1 on bg, 6.70:1 on surface-0 | #172554 / #1D4ED8 / #93C5FD | 8.15:1 on bg, 11.03:1 on surface-0 |
| Neutral | #EEF1F4 / #CCD3DB / #3E4751 | 8.33:1 on bg, 9.44:1 on surface-0 | #1D232B / #3A434E / #C3CAD2 | 9.57:1 on bg, 12.03:1 on surface-0 |

Body text inside callouts uses `--color-text-1`, which passes on every state background.

## Journey colours

Used for SVG strokes, glyphs and list borders. Each status also has a glyph and a stroke pattern, so colour is never the only cue.

| Token | Light | Dark | Pattern |
| --- | --- | --- | --- |
| `--color-journey-complete` | #15803D | #4ADE80 | check mark, solid stroke |
| `--color-journey-current` | #2563EB | #60A5FA | filled dot, thick stroke, ring |
| `--color-journey-upcoming` | #64748B | #94A3B8 | open circle, dashed stroke |
| `--color-journey-terminal-positive` | #15803D | #4ADE80 | star, double border |
| `--color-journey-terminal-negative` | #B91C1C | #F87171 | filled square, dotted stroke, square corners |

All five meet 3:1 against surface-0 in both themes (non-text minimum). Fill tokens reuse the state backgrounds.

## Focus

- `--focus-outline: 3px solid var(--color-focus)` and `--focus-offset: 2px` on every `:focus-visible` interactive element.
- The outline is at least 2px thick and meets 3:1 against adjacent colours (WCAG 2.4.13 is AAA, but the design meets its area guidance anyway).
- SVG route nodes show focus with a 4px stroke in the focus colour.

## Type scale

Base 16px. Tokens give size and line height separately.

| Token | Size | Line height |
| --- | --- | --- |
| `--text-xs` | 0.75rem | 1rem |
| `--text-sm` | 0.875rem | 1.25rem |
| `--text-base` | 1rem | 1.5rem |
| `--text-lg` | 1.125rem | 1.75rem |
| `--text-xl` | 1.25rem | 1.75rem |
| `--text-2xl` | 1.5rem | 2rem |
| `--text-3xl` | 1.875rem | 2.25rem |

Fonts: `--font-sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif` and `--font-mono: ui-monospace, "Cascadia Code", "Source Code Pro", monospace`. A tenant may point these at self-hosted font files.

## Spacing

`--space-1` to `--space-16`, in 4px steps from 4px to 64px. `--space-11` (44px) and `--target-min` set the minimum touch target.

## Components in tokens.css

Skip link, `.sr-only` and `.visually-hidden`, top row and footer, the sidebar shell (`.page-body`, `.sidebar`, `.sidebar-foot`, `.masquerade-banner`). `.badge` with five variants (each with a default glyph), `.callout`, `.btn` with primary, secondary, ghost and danger variants plus a dashed disabled style, `.card`, form controls with invalid and disabled states, `.journey-node--*`, SVG node classes, the strip, activity log entries, pagination and steppers.

`.voyage-label` (added 2026-11-01) styles the secondary Voyage pack line: `--text-sm`, `--color-text-2`, italic. It reuses existing tokens, so the palette and the contrast fixes above are unchanged. The `--color-journey-*` token names stay as code names. They are not shown to users.

## Layout tokens

Added 2026-11-01 for the sidebar shell (`01-navigation-home.md`, "Sidebar layout"). The colour tokens alias existing theme tokens. Dark values follow the theme without a second definition.

| Token | Value | Use |
| --- | --- | --- |
| `--sidebar-width` | 220px | Sidebar width from 900px up |
| `--topbar-height` | 3.5rem | Sticky offset and height of the sidebar |
| `--main-max` | 960px | Maximum width of main beside the sidebar |
| `--color-sidebar-bg` | `--color-surface-1` | Sidebar background |
| `--color-nav-active-bg` | `--color-surface-2` | Active link background |
| `--color-nav-active-text` | `--color-text-1` | Active link text |
| `--color-nav-active-accent` | `--color-brand` | 4px left bar on the active link |
| `--color-masquerade-bg` | `--color-state-warning-bg` | Masquerade banner background |
| `--color-masquerade-accent` | `--color-state-warning-text` | 4px left bar on the banner |

The brief named `--color-primary` for the active accent. This palette has no such token, so `--color-brand` is used. No alias was added.

Active link text on its background measures 13.98:1 in light mode and 13.31:1 in dark mode. The active link also has a leading bar. Phone controls have a 44px minimum target. At narrow widths the Menu button opens both navigation groups.

The release page and card colours also serve as the canvases for saved branding. Replaying an accepted palette uses those same colours. The logo upload preview and the server both measure the logo against the header surface.

The sidebar divider uses `--color-surface-3`, like the existing header and footer dividers. It is decorative, because the background and position already separate the sidebar from main.

## Accessibility notes

- Reduced motion stops the current ring pulse and replaces it with a static dashed ring.
- Disabled controls use a dashed border as well as a muted fill.
- Error fields use a 3px border and an "Error:" text prefix.

## Spec IDs

I-70, I-72, R-NF-03, ADR-014 (self-hosted fonts, no third-party assets).

## Open points

- Tenant overrides must pass the same contrast check. Recommendation: the tenant settings page runs the check server-side and refuses a failing pair.
