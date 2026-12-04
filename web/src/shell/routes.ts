// Every page of the `/app/` shell in one table (SA-09, ADR-014).
//
// The server serves an `/app/` page only after its page gate, whose page
// table is `PAGES` of `gen/api.ts` (generated from `fstp_access::PAGES`).
// This table is what `shell/main.ts` routes with: one router over every
// pattern (`core/pages.ts`), so two features can never claim the same
// path, and a test (`web/test/pages.test.ts`) checks that the client and
// the server list the same pages, so a new page cannot skip the gate.
//
// Each feature still exports its own routes. This module only says how
// each kind of feature route shows its page:
//
// - `PageRoute` tables (creator, onboarding, people, set-up, connect,
//   mailbox, journey, applicant): `mount(params, ctx)`.
// - `JudgingPage` tables (admin, post-grant, Judging): `mount(env,
//   params)` into the shell root. A Judging page also gets the "Proposal
//   status" strip when the journey read gives one (section 8.3, O-58).
// - Site pages: `mount()`.
//
// The home page `/app/` is not in the table: a route pattern cannot end
// in an empty segment, so `shell/main.ts` checks it first.

import { ADMIN_BRANDING_PAGES } from "../admin/branding/page.js";
import { ADMIN_ERASURE_PAGES } from "../admin/erasures/page.js";
import { ADMIN_PROFILE_PAGES } from "../admin/profiles/page.js";
import { SYSTEM_PAGES } from "../admin/system/page.js";
import { TEAM_PAGES } from "../admin/team/page.js";
import { PAGES as APPLICANT_PAGES } from "../applicant/app.js";
import type { PageContext, PageEntry } from "../core/pages.js";
import type { RouteDef } from "../core/router.js";
import { CREATOR_ROUTES, type PageRoute } from "../creator/routes.js";
import { POST_GRANT_PAGES } from "../grant/routes.js";
import { addJudgingStrip } from "../journey/pages.js";
import { JOURNEY_ROUTES } from "../journey/routes.js";
import { MAILBOX_PAGE_ROUTES } from "../mailbox/routes.js";
import { ONBOARDING_ROUTES } from "../onboarding/routes.js";
import { PEOPLE_ROUTES } from "../people/routes.js";
import { CONNECT_ROUTES } from "../connect/routes.js";
import { browserEnv, type JudgingPage } from "../reviewer/kit.js";
import { JUDGING_PAGES } from "../reviewer/judging.js";
import { SETUP_ROUTES } from "../setup/routes.js";
import { PAGES as SITE_PAGES } from "../site/pages.js";

/** The home page, which no route table holds (`shell/main.ts` `isHome`). */
export const HOME_PATTERN = "/app/";

/** The element the pages render into: the shell's `#app`, else the body. */
export function shellRoot(): HTMLElement {
  const app = document.getElementById("app");
  return app instanceof HTMLElement ? app : document.body;
}

/** A `PageRoute` as a table entry. */
function fromRoute(r: PageRoute): PageEntry {
  return {
    name: r.name,
    pattern: r.pattern,
    segments: r.segments,
    show: (ctx: PageContext) => r.mount(ctx.params, ctx),
  };
}

/** A `JudgingPage` as a table entry, optionally followed by the Judging strip. */
function fromJudging(p: JudgingPage, strip: boolean): PageEntry {
  return {
    ...p.route,
    show: async (ctx: PageContext) => {
      await p.mount(browserEnv(shellRoot()), ctx.params);
      if (strip && !ctx.signal.aborted) {
        await addJudgingStrip(ctx.path);
      }
    },
  };
}

/** Every page of the shell, the home page aside, in table order. */
export function appPages(): readonly PageEntry[] {
  return [
    ...SITE_PAGES.map((p): PageEntry => ({ name: p.name, pattern: p.pattern, segments: {}, show: () => p.mount() })),
    ...MAILBOX_PAGE_ROUTES.map(fromRoute),
    ...CREATOR_ROUTES.map(fromRoute),
    ...ONBOARDING_ROUTES.map(fromRoute),
    ...PEOPLE_ROUTES.map(fromRoute),
    ...CONNECT_ROUTES.map(fromRoute),
    ...SETUP_ROUTES.map(fromRoute),
    ...JOURNEY_ROUTES.map(fromRoute),
    ...APPLICANT_PAGES.map(fromRoute),
    ...ADMIN_BRANDING_PAGES.map((p) => fromJudging(p, false)),
    ...ADMIN_ERASURE_PAGES.map((p) => fromJudging(p, false)),
    ...ADMIN_PROFILE_PAGES.map((p) => fromJudging(p, false)),
    ...SYSTEM_PAGES.map((p) => fromJudging(p, false)),
    ...TEAM_PAGES.map((p) => fromJudging(p, false)),
    ...POST_GRANT_PAGES.map((p) => fromJudging(p, false)),
    ...JUDGING_PAGES.map((p) => fromJudging(p, true)),
  ];
}

/** Every page route the shell mounts from, the home page aside. */
export function appRoutes(): readonly RouteDef[] {
  return appPages().map((p) => ({ name: p.name, pattern: p.pattern, segments: p.segments }));
}

/** Every page pattern of the shell, the home page first. */
export function appPatterns(): readonly string[] {
  return [HOME_PATTERN, ...appRoutes().map((r) => r.pattern)];
}
