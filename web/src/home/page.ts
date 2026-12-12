// The home page `/app/`, "Your work" (R-NF-03, R-NF-04, I-86; M4 design
// sections 2.2 J0 to J8 and 3.9; `docs/design/01-navigation-home.md`
// "Your work home per role", approved by Daniel on 2026-11-01; the
// prototypes `home-voyager`, `home-reviewer`, `home-committee`,
// `home-coordinator`, `home-irc` and `home-admin`).
//
// Every sign-in lands here. The page reads the caller's own roles
// (`me.roles`) and own proposals (`proposal.list_own`), and lists one
// link per piece of work (`model.ts` `workOf`). It has one `h1`, "Your
// work", or "Administration" for a person who holds the tenant admin
// role only, then one card per role group, each with its `h2`:
//
// - an applicant's card per own proposal, headed by its title, with its
//   state as a chip beside the formal state name (I-96);
// - a reviewer's "N proposals need your score" (`me.assignments`);
// - a committee member's "N proposals to rank" (`committee.ranking`);
// - a coordinator's "N proposals need a knock-out decision"
//   (`intake.queue`) and "Queue health", the counts per state of each
//   call board, with no title and no applicant data (O-57);
// - an IRC member's "N nominated proposals for independent review"
//   (`me.irc_cases`), with no status strip (O-58);
// - a tenant admin's "Organisation settings", "First-time setup" and
//   "Members and roles" (`tenant.list_admins`), each linking the pages
//   this release has: the onboarding steps, the programme set-up and the
//   approvals;
// - the open calls, which anyone may read, in an "Other places" aside.
//
// The first card with work waiting is the primary card. Interim, pending the lead: the
// recent activity of the design needs the activity log filtered by the
// visibility function (I-93), which this release does not have, so it
// is left out rather than shown empty. A count whose read fails is
// left out too, and the card keeps its links.
//
// The page contract of the e2e specs (`e2e/navigation/support.ts`):
//
// - `main` holds `#home`, and `#home` holds `#home-work`: one `li` per
//   piece of work, each with one link `a[data-work="<kind>"]` whose text
//   names the work, such as the call or the proposal title.
// - A person with no role sees `#home-no-role`, which says so. The list
//   then holds the open calls only.
// - `#home-other` names each role this release has no page for.
// - `#home-signatory` names each signatory role the caller holds, one
//   `li[data-signatory="<role>"]` each (NOTE 5; design section 15.0,
//   2026-11-06).
// - Before the organisation is activated (ADR-021), a person the setup
//   gate refuses sees `#home-setup-notice` alone, which says the
//   organisation is still being set up. A tenant admin keeps the
//   onboarding links.
//
// Every element is built with `h`, and every text goes in as a text node.
// This file reads; `view.ts` draws the cards, rows and notices on the
// component kit (`ui/`, ADR-014).

import { call } from "../applicant/client.js";
import { frame, stateLabel } from "../applicant/ui.js";
import { type ProposalInfo, decodeOwnProposals } from "../applicant/wire.js";
import { h } from "../core/dom.js";
import type { Label } from "../core/i18n.js";
import { isIntakeQueue, isBoard } from "../coordinator/models.js";
import { isRankingView } from "../committee/models.js";
import { isIrcCase } from "../irc/models.js";
import { type ProgrammeRow, programmeName, readProgrammes } from "../creator/model.js";
import { isScoreSheet } from "../reviewer/models.js";
import {
  type AssignmentSummary,
  type Guard,
  browserEnv,
  isAssignmentSummary,
  isBool,
  isId,
  isText,
  list,
  readOp,
  record,
} from "../reviewer/kit.js";
import { decodeDisplayName } from "../admin/team/model.js";
import { type MyRoles, type OwnProposal, WORK_PATHS, type Work, type WorkItem, workOf } from "./model.js";
import { mailboxCount } from "../mailbox/pages.js";
import { teamInvitationCount } from "../applicant/invitations.js";
import { decodeQueue, type QueueRow } from "../grant/models.js";
import { homeLabel } from "./nav.js";
import { myRoles } from "./session.js";
import { journeyNav } from "../journey/links.js";
import { button } from "../ui/button.js";
import { banner } from "../ui/feedback.js";
import { loading } from "../ui/kit.js";
import { type HomeCard, applicantActs, cardElement, countWaits, primaryIndex, otherRolesCard, plainLinks, queueHealth, signatoryCard, stateLine } from "./view.js";

/** The path of one onboarding step (`onboarding/routes.ts`). */
function ONBOARDING_STEP(step: "organisation" | "administrators"): string {
  return `/app/admin/onboarding/${step}`;
}

/** A count heading: the `one` form for 1, else the `other` form. */
function counted(key: string, n: number): Label {
  return homeLabel(n === 1 ? `${key}_one` : `${key}_other`, { count: String(n) });
}

/** What the summaries of the home page read. A count is null when its read failed. */
interface Counts {
  readonly toScore: number | null;
  readonly toRank: number | null;
  readonly knockOut: number | null;
  readonly queue: ReadonlyMap<string, number> | null;
  readonly irc: number | null;
  readonly admins: number | null;
  /** The payment requests waiting on the caller's own line review (R-PR-08). */
  readonly toReview: number | null;
}

const isAdmins: Guard<{ readonly admins: readonly { readonly account: string; readonly handle: string; readonly verified: boolean }[] }> =
  record({ admins: list(record({ account: isId, handle: isText, verified: isBool })) });

/** The calls of the work items of `kind`, from their paths. */
function callsOf(items: readonly WorkItem[], kind: string): string[] {
  return items.filter((i) => i.kind === kind).map((i) => i.href.split("/")[3] ?? "").filter((c) => c !== "");
}

/** The sum of `n` over `xs`, or null when any read failed. */
async function sum<T>(xs: readonly T[], n: (x: T) => Promise<number | null>): Promise<number | null> {
  const all = await Promise.all(xs.map(n));
  let total = 0;
  for (const x of all) {
    if (x === null) {
      return null;
    }
    total += x;
  }
  return total;
}

/**
 * The reviewer assignments of `rows` that still need the caller's score,
 * or null when that cannot be read (R-CF-02, R-EV-02). A ranked proposal
 * takes no score, and the reviewer page reads it through the ranking of
 * its call, never its sheet (`reviewer/pages.ts`). So the ranking of each
 * call is read once, and a ranked proposal counts as scored.
 */
async function toScoreOf(env: ReturnType<typeof browserEnv>, rows: readonly AssignmentSummary[]): Promise<number | null> {
  const calls = [...new Set(rows.filter((x) => x.active && !x.stage2).map((x) => x.call))];
  const ranked = new Set<string>();
  for (const c of calls) {
    const v = await readOp(env, "committee.ranking", { call: c }, isRankingView);
    if (v.ok) {
      for (const row of v.data) {
        ranked.add(row.proposal);
      }
    } else if (v.problem.kind !== "refused") {
      return null;
    }
  }
  return sum(rows, (x) => needsScore(env, x, ranked));
}

/**
 * 1 when the reviewer assignment `x` still needs the caller's score, 0
 * when it does not, or null when that cannot be read. The list holds
 * unreleased assignments only. One awaiting the declaration needs the
 * declaration and then the score. An active one needs a score while its
 * sheet holds no current one. A ranked proposal, or a sheet the route
 * refuses, is closed to scoring: the sheet opens in STAGE1 and STAGE2 only.
 */
async function needsScore(
  env: ReturnType<typeof browserEnv>,
  x: AssignmentSummary,
  ranked: ReadonlySet<string>,
): Promise<number | null> {
  if (x.awaiting_declaration) {
    return 1;
  }
  if (!x.active || (!x.stage2 && ranked.has(x.proposal))) {
    return 0;
  }
  const sheet = await readOp(env, "review.score_sheet", { assignment: x.assignment }, isScoreSheet);
  if (sheet.ok) {
    return sheet.data.current === null ? 1 : 0;
  }
  return sheet.problem.kind === "refused" ? 0 : null;
}

/**
 * 1 when the IRC case `x` is a nomination in independent review, 0 when
 * it is not, or null when that cannot be read (O-58). One awaiting the
 * declaration counts. An active one counts while its case reads, which it
 * does in IRC_REVIEW only. The count names no proposal state.
 */
async function inIrcReview(env: ReturnType<typeof browserEnv>, x: AssignmentSummary): Promise<number | null> {
  if (x.awaiting_declaration) {
    return 1;
  }
  if (!x.active) {
    return 0;
  }
  const c = await readOp(env, "irc.case", { irc_assignment: x.assignment }, isIrcCase);
  if (c.ok) {
    return 1;
  }
  return c.problem.kind === "refused" ? 0 : null;
}

let reviewCount: Promise<number | null> | null = null;

/**
 * The payment requests waiting on the caller's own line review, read once per page load from
 * `payment.queue`, or null when it cannot be read (R-PR-08). The cell lists a request for
 * review only to an active assigned reviewer of its grant.
 */
export function paymentReviewCount(): Promise<number | null> {
  reviewCount ??= readOp(browserEnv(document.body), "payment.queue", {}, (v): v is readonly QueueRow[] => decodeQueue(v) !== null)
    .then((q) => (q.ok ? (decodeQueue(q.data) ?? []).filter((r) => r.task === "review").length : null))
    .catch(() => null);
  return reviewCount;
}

/** Reads the counts the caller's cards show. Each read is made only for a card the caller has. */
async function readCounts(w: Work, r: MyRoles): Promise<Counts> {
  const env = browserEnv(document.body);
  const has = (kind: string): boolean => w.items.some((i) => i.kind === kind);
  const toScore = has("assignments")
    ? readOp(env, "me.assignments", {}, list(isAssignmentSummary)).then((a) =>
        a.ok ? toScoreOf(env, a.data.filter((x) => x.kind === "reviewer")) : null,
      )
    : Promise.resolve(null);
  const toRank = sum(callsOf(w.items, "ranking"), async (c) => {
    const v = await readOp(env, "committee.ranking", { call: c }, isRankingView);
    return v.ok ? v.data.length : null;
  });
  const knockOut = sum(callsOf(w.items, "intake"), async (c) => {
    const q = await readOp(env, "intake.queue", { call: c }, isIntakeQueue);
    return q.ok ? q.data.proposals.filter((p) => p.state === "SUBMITTED").length : null;
  });
  const queue = has("intake")
    ? Promise.all(
        callsOf(w.items, "intake").map((c) => readOp(env, "call.board", { call: c }, isBoard)),
      ).then((boards) => {
        const out = new Map<string, number>();
        for (const b of boards) {
          if (!b.ok) {
            return null;
          }
          for (const row of b.data) {
            out.set(row.state, (out.get(row.state) ?? 0) + 1);
          }
        }
        return out;
      })
    : Promise.resolve(null);
  const irc = has("irc-cases")
    ? readOp(env, "me.irc_cases", {}, list(isAssignmentSummary)).then((a) =>
        a.ok ? sum(a.data.filter((x) => x.kind === "irc"), (x) => inIrcReview(env, x)) : null,
      )
    : Promise.resolve(null);
  const admins = r.tenantAdmin
    ? readOp(env, "tenant.list_admins", {}, isAdmins).then((a) => (a.ok ? a.data.admins.length : null))
    : Promise.resolve(null);
  const toReview = has("assignments") ? paymentReviewCount() : Promise.resolve(null);
  return {
    toScore: await toScore,
    toReview: await toReview,
    toRank: has("ranking") ? await toRank : null,
    knockOut: has("intake") ? await knockOut : null,
    queue: await queue,
    irc: await irc,
    admins: await admins,
  };
}

/** The cards of the caller's work, in the order of the design: own proposals first. */
function cards(w: Work, own: readonly ProposalInfo[], c: Counts): { readonly main: HomeCard[]; readonly after: HTMLElement[] } {
  const out: HomeCard[] = [];
  const after: HTMLElement[] = [];
  const of = (pred: (i: WorkItem) => boolean): WorkItem[] => w.items.filter(pred);

  // J4: one card per own proposal, headed by its title.
  for (const i of of((x) => x.kind === "proposal")) {
    const id = i.href.split("/")[3] ?? "";
    const p = own.find((x) => x.proposal === id);
    out.push({
      id: `home-proposal-${id}`,
      title: p !== undefined && p.title.trim() !== "" ? p.title : homeLabel("home.proposal", { id }),
      intro: null,
      body: p === undefined ? [journeyNav(id)] : [stateLine(p.state, stateLabel(p.state), p.proposal), journeyNav(id)],
      items: [i, ...of((x) => x.kind === "grant" && x.href === `/app/grants/${id}`)],
      waiting: p !== undefined && applicantActs(p.state),
    });
  }
  const proposals = of((x) => x.kind === "proposals" || (x.kind === "grants" && x.group === "applicant"));
  if (proposals.length > 0) {
    out.push({ id: "home-applications", title: homeLabel("home.group.applicant"), intro: null, body: [], items: proposals, waiting: false });
  }
  const guardian = of((x) => x.group === "guardian");
  if (guardian.length > 0) {
    // The guardian reaches the progress map and the activity log, which
    // hold the full journey as a Receiving binding reads it, with their own
    // consent steps (O-60), by clicking from the home page.
    out.push({
      id: "home-guardian",
      title: homeLabel("home.group.guardian"),
      intro: null,
      body: guardian.map((i) => journeyNav(i.href.split("/")[3] ?? "")),
      items: guardian,
      waiting: false,
    });
  }

  // J5: the coordinator.
  const coordinator = of((x) => x.group === "coordinator");
  if (coordinator.length > 0) {
    out.push({
      id: "home-coordinator",
      title: c.knockOut === null ? homeLabel("home.group.coordinator") : counted("home.knock_out", c.knockOut),
      intro: homeLabel("home.knock_out.intro"),
      body: [],
      items: coordinator,
      waiting: countWaits(c.knockOut),
    });
    if (c.queue !== null) {
      after.push(queueHealth(c.queue));
    }
  }

  // R-PR-08 (lane m5/polish-access): an assigned reviewer with payment lines to decide gets
  // a card first, linking to Operations, which lists each request to review.
  if (c.toReview !== null && c.toReview > 0) {
    out.push({
      id: "home-payment-review",
      title: counted("home.to_review_payments", c.toReview),
      intro: homeLabel("home.to_review_payments.intro"),
      body: [],
      items: [{ kind: "operations", href: WORK_PATHS.operations, text: { id: "home.work.payment_review", args: {} }, group: "committee" }],
      waiting: true,
    });
  }

  // J6: the reviewer's assignments.
  const assignments = of((x) => x.kind === "assignments" || (x.kind === "grants" && x.group === "committee"));
  if (assignments.length > 0) {
    out.push({
      id: "home-reviewer",
      title: c.toScore === null ? homeLabel("home.group.reviewer") : counted("home.to_score", c.toScore),
      intro: homeLabel("home.to_score.intro"),
      body: [],
      items: assignments,
      waiting: countWaits(c.toScore),
    });
  }

  // J7: the committee's rankings and open rounds.
  const committee = of((x) => x.kind === "ranking" || x.kind === "cut-off-round");
  if (committee.length > 0) {
    out.push({
      id: "home-committee",
      title: c.toRank === null ? homeLabel("home.group.committee") : counted("home.to_rank", c.toRank),
      intro: homeLabel("home.to_rank.intro"),
      body: [],
      items: committee,
      waiting: countWaits(c.toRank),
    });
  }

  // J8: the IRC, with no status strip (O-58).
  const irc = of((x) => x.group === "irc");
  if (irc.length > 0) {
    out.push({
      id: "home-irc",
      title: c.irc === null ? homeLabel("home.group.irc") : counted("home.irc", c.irc),
      intro: homeLabel("home.irc.intro"),
      body: [],
      items: irc,
      waiting: countWaits(c.irc),
    });
  }

  // J0, J1, J2: the tenant admin. The onboarding item is there only
  // while the organisation waits for its activation.
  const onboarding = of((x) => x.kind === "onboarding");
  const settingUp = onboarding.length > 0;
  if (settingUp || of((x) => x.group === "tenant_admin").length > 0) {
    out.push({
      id: "home-org",
      title: homeLabel("home.admin.org"),
      intro: homeLabel(settingUp ? "home.admin.org.intro" : "home.admin.org.intro_active"),
      body: [
        plainLinks([
          // ADR-028 record of lane L20: whether everything runs, in plain words.
          { href: WORK_PATHS.system, text: homeLabel("home.work.system"), work: "system" },
          ...(settingUp ? [{ href: ONBOARDING_STEP("organisation"), text: homeLabel("home.work.org") }] : []),
          { href: WORK_PATHS.branding, text: homeLabel("home.work.branding"), work: "branding" },
          { href: WORK_PATHS.terminology, text: homeLabel("home.work.terminology"), work: "terminology" },
          { href: WORK_PATHS.erasures, text: homeLabel("home.work.erasures"), work: "erasures" },
          // Daniel, 2026-11-15 (late): tenant copies of funder profiles.
          { href: WORK_PATHS.funderProfiles, text: homeLabel("home.work.funder_profiles"), work: "funder-profiles" },
        ]),
      ],
      items: [],
      waiting: false,
    });
    if (settingUp) {
      out.push({
        id: "home-setup",
        title: homeLabel("home.admin.setup"),
        intro: homeLabel("home.admin.setup.intro"),
        body: [],
        items: onboarding,
        waiting: true,
      });
    }
    out.push({
      id: "home-members",
      title: homeLabel("home.admin.members"),
      intro: c.admins !== null ? counted("home.admin.members.count", c.admins) : homeLabel(settingUp ? "home.admin.members.intro" : "home.admin.members.intro_active"),
      body: settingUp ? [plainLinks([{ href: ONBOARDING_STEP("administrators"), text: homeLabel("home.work.admins") }])] : [],
      // SA-11: the member page of the organisation.
      items: of((x) => x.kind === "members"),
      waiting: false,
    });
  }
  const setup = of((x) => x.group === "tenant_admin" && x.kind !== "onboarding" && x.kind !== "members");
  if (setup.length > 0) {
    out.push({ id: "home-programmes", title: homeLabel("home.admin.programmes"), intro: null, body: [], items: setup, waiting: false });
  }

  // M5: the Operations queues.
  const operations = of((x) => x.group === "operations");
  if (operations.length > 0) {
    out.push({
      id: "home-operations",
      title: homeLabel("home.group.operations"),
      intro: homeLabel("home.operations.intro"),
      body: [],
      items: operations,
      waiting: false,
    });
  }

  // J1, J3: the programme staff.
  const programme = of((x) => x.group === "programme");
  if (programme.length > 0) {
    out.push({ id: "home-programme", title: homeLabel("home.group.programme"), intro: null, body: [], items: programme, waiting: false });
  }
  return { main: out, after };
}

/** The `creator.list_programmes` reply, as `creator/model.ts` reads it. */
function isProgrammeList(v: unknown): v is { readonly programmes: readonly ProgrammeRow[] } {
  return readProgrammes(v) !== null;
}

/** Whether the caller holds the tenant admin role and nothing else. */
/** Mounts the home page. */
export function mountHome(): void {
  const f = frame(homeLabel("home.title"));
  // The heading that `frame` made moves into the page head, with the
  // line that says what the page holds under it once the roles are read.
  const intro = h("div", { class: "home-intro" });
  f.heading.id = "home-title";
  f.main.prepend(h("div", { class: "ui-page-head" }, [h("div", {}, [f.heading, intro])]));
  const home = h("section", { id: "home", "aria-labelledby": "home-title" }, [loading(homeLabel("home.loading"), 6)]);
  f.main.append(home);
  const failed = (): void => {
    f.alerts.show([homeLabel("home.failed")]);
    home.replaceChildren();
  };
  (async () => {
    const a = await myRoles();
    if (a.kind === "signed_out") {
      // The shell opens the login page (`session.ts`).
      home.replaceChildren(h("p", { role: "status" }, [homeLabel("home.signed_out")]));
      return;
    }
    if (a.kind === "setting_up") {
      // ADR-021: until the organisation is activated, a person the setup
      // gate holds back sees one plain notice and nothing else.
      home.replaceChildren(
        banner({ tone: "info", body: [homeLabel("home.setup_notice")], live: "polite", id: "home-setup-notice", data: { "data-setup": "" } }),
      );
      return;
    }
    if (a.kind !== "roles") {
      failed();
      return;
    }
    if (!a.setup) {
      const name = await readOp(browserEnv(document.body), "me.display_name", {}, (v): v is { display_name: string | null } => decodeDisplayName(v) !== undefined);
      if (name.ok && name.data.display_name) f.heading.textContent = homeLabel("home.greeting", { name: name.data.display_name });
    }
    // ADR-021: before activation a tenant admin's home holds the
    // onboarding work alone, and reads nothing the cell refuses.
    const setup = a.setup;
    const listed = setup
      ? ({ ok: true, value: [] } as const)
      : await call("proposal.list_own", {}, undefined, decodeOwnProposals);
    const infos: readonly ProposalInfo[] = listed.ok ? listed.value : [];
    const own: readonly OwnProposal[] | null = listed.ok
      ? listed.value.map((p) => ({ proposal: p.proposal, role: p.role, title: p.title, state: p.state }))
      : null;
    // R-AU-01, SA-08: a tenant admin reads the audit log of every
    // programme of the tenant, so the home lists them.
    const programmes =
      a.roles.tenantAdmin && !setup
        ? await readOp(browserEnv(document.body), "creator.list_programmes", {}, isProgrammeList)
        : null;
    // The list names each programme too (R-NF-04), in the same read.
    const listedProgrammes = programmes !== null && programmes.ok ? programmes.data.programmes : [];
    const all = workOf(
      a.roles,
      own,
      (c) => homeLabel("home.call", { id: c }),
      (p) => homeLabel("home.proposal", { id: p }),
      listedProgrammes.map((p) => p.id),
      new Map(listedProgrammes.flatMap((p) => {
        const name = programmeName(null, p.name);
        return name === null ? [] : [[p.id, name] as const];
      })),
    );
    // Once the organisation is active, onboarding is complete: the home
    // shows no onboarding prompt (Daniel's user, 2026-12-11).
    const w: Work = setup
      ? { ...all, items: all.items.filter((i) => i.group === "tenant_admin" && i.kind === "onboarding") }
      : { ...all, items: all.items.filter((i) => i.kind !== "onboarding") };
    const counts = await readCounts(w, a.roles);
    const { main, after } = cards(w, infos, counts);
    const everyone = w.items.filter((i) => i.group === "everyone");
    intro.replaceChildren(
      w.noRole
        ? h("p", { id: "home-no-role" }, [homeLabel("home.no_role")])
        : h("p", {}, [homeLabel(setup ? "home.setup_status" : "home.intro")]),
    );
    // What waits for the person comes first, one notice per row.
    const notices: HTMLElement[] = [];
    // ADR-021: until the organisation is activated, a tenant admin reads
    // that only onboarding runs, and where the activation is.
    if (setup) {
      notices.push(h("section", { id: "home-setup-admin", "data-setup": "" }, [
        h("div", {}, [
          h("h2", {}, [homeLabel("home.setup_title")]),
          h("p", {}, [homeLabel("home.setup_admin")]),
        ]),
        button({
          kind: "link",
          href: WORK_PATHS.onboarding,
          label: homeLabel("home.setup_admin.link"),
          variant: "primary",
          data: { "data-setup-link": "", "data-work": "onboarding" },
        }),
      ]));
    }
    // Lane m6/mailbox: the way to the work waiting for the caller.
    const open = setup ? null : await mailboxCount();
    if (open !== null) {
      notices.push(
        banner({
          tone: open === 0 ? "neutral" : "info",
          body: [
            h("a", { href: WORK_PATHS.mailbox, "data-mailbox-link": "", "data-open": String(open) }, [
              open === 0 ? homeLabel("home.mailbox_none") : homeLabel("home.mailbox", { count: String(open) }),
            ]),
          ],
          id: "home-mailbox",
        }),
      );
    }
    // F-079, ADR-038: the team invitations addressed to the person, shown
    // only while one waits, with the page where they answer.
    const invited = setup ? null : await teamInvitationCount();
    if (invited !== null && invited > 0) {
      notices.push(
        banner({
          tone: "info",
          body: [
            h("a", { href: "/app/team-invitations", "data-team-invitations": String(invited) }, [
              homeLabel("home.team_invitations", { count: String(invited) }),
            ]),
          ],
          id: "home-team-invitations",
        }),
      );
    }
    const lead = primaryIndex(main);
    const work = h("div", { id: "home-work", class: "home-layout" }, [
      h("div", { class: "home-cards" }, [...main.map((c, n) => cardElement(c, !setup && n === lead)), ...after]),
      ...(setup
        ? []
        : [
            h("aside", { class: "home-aside", "aria-label": homeLabel("home.other_places") }, [
              cardElement({ id: "home-calls", title: homeLabel("home.group.everyone"), intro: homeLabel("home.calls.intro"), body: [], items: everyone, waiting: false }, false),
            ]),
          ]),
    ]);
    home.replaceChildren(
      ...(notices.length === 0 ? [] : [h("div", { class: "home-notices" }, notices)]),
      ...(setup ? [] : [work]),
      ...signatoryCard(w.signatories),
      ...otherRolesCard(w.other),
    );
  })().catch(failed);
}
