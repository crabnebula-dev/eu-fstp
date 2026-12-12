# 01. Information architecture, navigation and "Your work" home

Status: draft, updated with Daniel's decisions of 2026-11-01. Prototypes: `nav-pattern.html` and the seven `home-*.html` files. The sign-in path before a home is in `auth-signup.html`, `auth-check-email.html`, `auth-enrol.html` and `auth-signin.html` (see `03-applicant-screens.md`).

## Purpose and audience

Every signed-in person lands on a home page that shows their own work. Today the demo lands every sign-in on the account page with no way into the app (`design-brief.md`; `m4-demo.md` J0; `spec-questions.md` item 13). This item fixes that.

Audience: all nine role groups. The first screen says what to do next in plain grant-process words.

## Sidebar layout

Added 2026-11-01. Signed-in pages use a left sidebar for navigation. Public pages keep their links in the top row.

Page structure, in source order: skip link, top bar (`<header>`), then `<div class="page-body">` with `<aside class="sidebar" aria-label="Main navigation">` and `<main id="main-content">`, then the footer.

| Area | Desktop, 900px and wider | Below 900px |
| --- | --- | --- |
| Top bar | Full width and sticky. Tenant mark, spacer, Notifications, Help. The avatar is hidden. | Same, plus the avatar link to `/app/me`. |
| Sidebar | 220px (`--sidebar-width`), sticky below the top bar, full height minus the top bar, scrolls on its own. | A vertical list under the top bar. Always visible, no menu button, no script. |
| Main | Fills the rest. At most 960px (`--main-max`), centred in the space left of the sidebar. | Full width. |

Sidebar slots, top to bottom:

1. Masquerade banner. Hidden unless a Tenant admin is in masquerade mode. See "Masquerade mode".
2. Role chip. "Signed in as Applicant", or "Viewing as Applicant" in masquerade mode.
3. "Navigation" label, shown visually and hidden from screen readers. The `<nav>` carries the accessible name "Main navigation".
4. Role links as one vertical list. The active link has `aria-current="page"`, bold weight, a 4px left bar in `--color-brand` and a light blue background.
5. Account (`/app/me`) and Sign out, pinned to the bottom. On desktop they replace the top bar avatar. Below 900px only Sign out shows, because the avatar is back in the top bar.

All layout rules live in `design/tokens.css`, section "5b. Layout: sidebar shell". No prototype sets layout in its own `<style>` block.

## Layout and routing contract

The prototypes are static, but the shell follows the shape a router expects. Engineering can map it to layout routes in the in-house router or in a framework router, if one is chosen later. This document does not choose a framework.

| Layout | Route group | Pages | Slots |
| --- | --- | --- | --- |
| `PublicLayout` | Public paths, no session needed | auth-signup, auth-check-email, auth-enrol, auth-signin, calls-public, call-detail-public, public-grants, public-calls-feed | Top bar with brand, public links and language. Main outlet. Footer. |
| `AppLayout` | `/app/...`, session required | All 61 other prototypes | Top bar with brand and tools. Sidebar with the five slots above. Main outlet. Footer. |

Rules for the implementation:

- A page renders only its main content. It never builds the top bar or the sidebar.
- The layout follows from the route group, not from a per-page choice. In the generator this is `layoutFor(role)`.
- The sidebar links come from one role navigation table (`NAV` in the generator). The shell picks the list from the session role.
- The active link is the item whose route matches the current route. The shell sets `aria-current="page"` on it.
- Masquerade state is a session flag read by the shell. Pages do not know about it. While it is set, the shell shows the banner, switches the nav to the viewed role and disables every action.
- Public pages never render the sidebar or the masquerade slot.

## Masquerade mode

Added 2026-11-01. A Tenant admin can view the platform as another role sees it, to help a member who reports a problem. The view is read-only. Daniel decided on 2026-11-01 that it shows synthetic sample data only, never real records, and changes no access rule (`SPEC/12-journey-ui.md` section 8.6).

- Entry point: Administration home, section "Support tools", then `admin-masquerade.html`. It is also in the admin sidebar as "Support tools".
- `admin-masquerade.html` lists 10 roles. Each row has a "View as [role]" link to that role's home page. In the prototype the links are static. TODO(js): real masquerade needs a session flag.
- Banner text: "Masquerading as [role]. This is a read-only admin view. You are still signed in as a.chen@horizon-bridges.example. Exit masquerade." Exit masquerade goes back to Administration.
- The banner is the first element inside the page body, at the top of the sidebar, above the viewed role's links. It uses the warning background with a 4px amber left bar.
- Every signed-in page has the banner in its markup with `class="masquerade-banner masquerade-banner--hidden"`. Two pages show it as a demonstration: `home-voyager.html` (Applicant) and `reviewer-scoring.html` (Assigned reviewer).
- No action taken during masquerade is recorded against any real account. In production all actions are disabled. The two demonstration pages show the layout only, so their buttons keep their normal state.

## Top row

The top row below describes the public layout. On signed-in pages the role links and the role chip move to the sidebar. The Account menu in the header opens Your account, Security and Sign out at every width. Get help sits beside it.

Order, left to right: tenant mark | role links | spacer | role chip | Notifications | Help | Account avatar.

| Element | Behaviour | Key |
| --- | --- | --- |
| Tenant mark and name | Link to Home. Logo and name are tenant tokens, self-hosted. | `nav.brand` |
| Role links | Every page the person may open without an id. Current page has `aria-current="page"`, bold weight and a 3px bar. | `nav.*` |
| Role chip | "Signed in as Applicant". Text only, so people with several roles know which view is active. | `nav.role_chip` |
| Notifications | Link with a number badge and hidden text "unread". The number is the cue, colour is extra. | `nav.notifications`, `nav.unread` |
| Help | Help for the current page. | `nav.help` |
| Account | Avatar with initials, or a person glyph when no initials exist. Link to `/app/me`. Accessible name "Account: {handle}". | `nav.account` |

The row wraps on narrow screens. It needs no menu button and no script. Every link keeps a 44 by 44 pixel target (WCAG 2.5.8).

The footer carries platform attribution (P-68) and funder visibility text, both marked TODO(legal) (`m4-design.md` §3.9).

## Navigation per role group

A person with roles in several groups sees the union of items, de-duplicated, with the role chip naming the active programme role. SoD-01 keeps most people inside one group per programme.

| Role group | Items after Home |
| --- | --- |
| Applicant (applicant, team member, grantee) | My applications, Open calls, Support |
| Programme manager and call drafter | Programmes, Calls, Programme editor |
| FSTP coordinator | Proposals, Calls, Programmes, People |
| Assigned reviewer | My assignments, Conflicts |
| Committee member | Rankings, My assignments |
| IRC member | Reviews |
| Finance and operations (finance approver, payment releaser, contract signatory) | Payments, Contracts |
| Auditor | Audit trail, History export |
| Tenant admin | People, Programmes, Tenant settings |

Public visitors see Open calls, How it works and Sign in. Public pages work with scripts off (R-PB-04).

The spec groups these roles as Receiving, Drafting, Judging and Operations (`12-journey-ui.md` §8). The UI shows role names, not group names.

## "Your work" home per role

Every home has the same three parts: one primary card, count summaries, and recent activity filtered by the visibility function (I-93).

| Role | Primary card | Counts | Recent activity |
| --- | --- | --- | --- |
| Applicant | The proposal with the nearest deadline. Plain stage label, formal state, id, deadline in both zones, one primary action. The Voyage label is a secondary line. | Open calls badge, Support card with mentor state | State changes, reminders, questions received on own proposals |
| Programme manager | The programme set-up draft with the next open step, or a pending approval request | Calls by call state (DRAFT, APPROVED, PUBLISHED) | Approvals given and requested, call edits that returned a call to DRAFT |
| Coordinator | "N proposals need a knock-out decision" | Queue health: per-state counts with pseudonymous ids only (O-57, §8.3). Overdue clock callout. | State changes the coordinator recorded, overdue clocks |
| Reviewer | "N proposals need your score" | Assigned, questions open, scored | Answers received, scores recorded |
| Committee | Ranking round with proposal count and budget remaining (R-EV-08) | Proposals RANKED, recusals, ballots cast | State changes into RANKED, recusals |
| IRC | "N nominated proposals for independent review" | Nominations | Nominations only. No proposal status strip anywhere (O-58). |
| Finance | Approver: requests awaiting approval. Releaser: approved requests awaiting release, as a separate section (SoD-04, I-05). | Contracts awaiting signature, payments released | Payment request state changes |
| Auditor | Proposal history with export (O-59) | Audit trail count, erasure log count | None. The auditor views logs, not a personal activity list. |
| Tenant admin | Pending role grants needing a second admin (SoD-07), and policies awaiting activation | People, programmes | Role grants and revocations |

### Empty states

- Applicant with no proposals: "You have no applications yet" with "See open calls" (`home.applicant.empty.*`).
- Reviewer with no assignments: "No proposals are assigned to you right now. We will notify you when one is."
- Any list with no entries: "No activity yet."

## The 3-click rule

Each role reaches its primary task in at most three clicks from sign-in. Sign-in always lands on Home, never on the account page.

| Role | Path | Clicks |
| --- | --- | --- |
| Applicant in STAGE2 | Sign in, Home, "Answer reviewer questions" | 1 |
| Applicant starting | Home, "See open calls", call card "Read the call", "Start a proposal" | 3 |
| Programme manager | Home, "Programme editor", step | 2 |
| Coordinator | Home, "Start conflict check" | 1 |
| Reviewer | Home, "Score this proposal" | 1 |
| Committee | Home, "Review rankings" | 1 |
| IRC | Home, "Review nomination" | 1 |
| Finance approver | Home, "Review approvals", request | 2 |
| Payment releaser | Home, "Review releases", request | 2 |
| Auditor | Home, "Open proposal history", proposal | 2 |
| Tenant admin | Home, "People", person | 2 |

## Copy keys

`nav.brand`, `nav.home`, `nav.my_applications`, `nav.open_calls`, `nav.support`, `nav.proposals`, `nav.calls`, `nav.programmes`, `nav.people`, `nav.programme_setup`, `nav.my_assignments`, `nav.conflicts`, `nav.rankings`, `nav.reviews`, `nav.payments`, `nav.contracts`, `nav.audit_trail`, `nav.history_export`, `nav.tenant_settings`, `nav.notifications`, `nav.unread`, `nav.help`, `nav.account`, `nav.role_chip`, `nav.skip_to_main`, `home.title`, `home.welcome`, `home.primary.kicker`, `home.recent_activity`, `home.activity.open_full`, `home.applicant.empty.title`, `home.applicant.empty.body`, `home.coordinator.queue_health`, `home.coordinator.overdue`, `home.finance.sod_note`, `home.auditor.read_only`, `footer.attribution`, `footer.funder`.

## Accessibility notes

- One `<nav aria-label="Main navigation">` per page. The prototype `nav-pattern.html` has three more inside its examples, labelled "(example a)" to "(example c)" for review only.
- Sidebar: source order is top bar, sidebar, then main, so Tab order matches reading order. The skip link jumps past the sidebar.
- The active sidebar link is marked by `aria-current`, bold weight and a left bar, never colour alone. Its text passes 8:1 on its background in both themes.
- `aria-current="page"` marks the active item. It is also shown by weight and an underline bar, never colour alone.
- The skip link is the first focusable element and moves focus to `<main id="main-content">`.
- No keyboard trap. There are no menus that capture focus. Tab order follows reading order.
- When payment reviews arrive, the sidebar adds Operations in place so keyboard focus stays on the current link.
- The notification count has hidden text "unread" so screen readers announce "2 unread".
- Mobile: the top row wraps to two lines and the sidebar list sits below it. Primary action buttons span the card width below 52rem. Field help, account links and the demo switch each have a touch target of at least 44px in both dimensions.
- Headings: one `h1` "Your work", then `h2` per card.

## Spec IDs

R-NF-03 (WCAG 2.2 AA), R-NF-04 (every string is a catalogue key), I-96 (displayed label beside the formal state on the primary card), I-93 (activity filtered per viewer), O-57, O-58, O-59, SoD-04, SoD-07, I-05, R-EV-08, R-PB-04, P-68.

## Open points

- The programme manager and tenant admin homes are specified here but have no prototype yet.
- Whether a person with roles in two groups sees one merged home or a role switcher. Recommendation: one merged home with a section per role.
- Default vocabulary pack: resolved. Plain grant language is the platform default and Voyage is opt-in per tenant (Daniel's decision, 2026-11-01). Until O-55 is amended, this is a design decision pending a spec update (`spec-questions.md` item 11).
- Public navigation: "Sign in" now links to `auth-signin.html`. The public call page uses a minimal navigation with "Back to calls" and "Sign in". The IRC navigation gains "My cases" (`irc-cases.html`).
