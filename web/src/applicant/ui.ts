// The frame and the shared parts of the applicant and call pages (R-NF-03,
// R-NF-04; M4 design section 3.9, ADR-014).
//
// Every page has the document language and title, one `main` landmark
// with its `h1`, and one alert region for refusals. Every element is
// built with `h`, and every text goes in as a text node. Every control
// has a bound label. A field error is linked to its field.

import { dayWords, instantWords, formalName, stateWords } from "../ui/format.js";
import { h } from "../core/dom.js";
import type { AlertRegion } from "../ui/feedback.js";
import { ruleHelp } from "../ui/help.js";
import { loading } from "../ui/kit.js";
import { page } from "../ui/layout.js";
import { isSetupRefusal } from "../core/setup.js";
import { type ApprovedText, type I18n, type Label, createI18n } from "../core/i18n.js";
import { CALLS_APPROVED, CALLS_LABELS } from "../calls/messages.en.js";
import type { Failure } from "./client.js";
import { APPLICANT_APPROVED, APPLICANT_LABELS, FOOTER_APPROVED } from "./messages.en.js";
import type { ProposalState } from "./rules.js";
import type { Day, Instant } from "./wire.js";
import { appShell } from "../home/nav.js";
import { legalPath } from "../shell/legal.js";

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------

let catalogue: I18n | null = null;

/**
 * The English catalogue of the applicant and call pages. Interim, pending
 * the lead: the shell passes no locale or terminology overrides yet, so
 * the pages use English without overrides.
 */
function i18n(): I18n {
  catalogue ??= createI18n({
    catalogues: [
      {
        locale: "en",
        labels: { ...CALLS_LABELS, ...APPLICANT_LABELS },
        approved: { ...CALLS_APPROVED, ...APPLICANT_APPROVED, ...FOOTER_APPROVED },
      },
    ],
    locale: "en",
  });
  return catalogue;
}

/** The interface string `id`. */
export function t(id: string, args?: Readonly<Record<string, string>>): Label {
  return i18n().label(id, args);
}

/** The approved wording `id`. */
export function approved(id: string): ApprovedText {
  return i18n().approved(id);
}

/** The locale of the catalogue. */
export function locale(): string {
  return i18n().locale;
}

/** The words of a proposal state, from the one state map (`ui/format.ts`). */
export function stateLabel(s: ProposalState): string {
  return stateWords(s);
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/** The page paths of the applicant and call pages. */
export const APP = Object.freeze({
  calls: "/app/calls",
  call: (c: string): string => `/app/calls/${c}`,
  guide: (c: string): string => `/app/calls/${c}/guide`,
  proposals: "/app/proposals",
  proposal: (p: string): string => `/app/proposals/${p}`,
  workspace: (p: string): string => `/app/proposals/${p}/workspace`,
  plan: (p: string): string => `/app/proposals/${p}/plan`,
  eligibility: (p: string): string => `/app/proposals/${p}/eligibility`,
  submit: (p: string): string => `/app/proposals/${p}/submit`,
  stage2: (p: string): string => `/app/proposals/${p}/stage2`,
  negotiation: (p: string): string => `/app/proposals/${p}/negotiation`,
  guardian: (p: string): string => `/app/proposals/${p}/guardian`,
  team: (p: string): string => `/app/proposals/${p}/team`,
  teamInvitations: "/app/team-invitations",
  notices: "/app/notices",
});

// ---------------------------------------------------------------------------
// Frame
// ---------------------------------------------------------------------------

/** The parts of a page that its code fills. */
export interface Frame {
  /** The element the page renders into: the shell's `#app`, or the body. */
  readonly root: HTMLElement;
  /** The one `main` landmark. */
  readonly main: HTMLElement;
  /** The `h1` of the page. */
  readonly heading: HTMLElement;
  /** The page's `role="alert"` region, hidden while it is empty. */
  readonly alerts: AlertRegion;
  /** The root of `alerts`, for a page that still writes it directly. */
  readonly alert: HTMLElement;
}

function rootElement(): HTMLElement {
  const app = document.getElementById("app");
  return app instanceof HTMLElement ? app : document.body;
}

/**
 * The elements every page's footer shows (M4 design section 3.9
 * "Footer"; P-68, R-WL-04, I-69 seam). No member is optional, so no page
 * can leave one out, and each is approved wording, which tenant
 * terminology never overrides (I-72 seam).
 *
 * The AI disclosure, the Data Act information and the funder visibility
 * elements belong to the pages where they apply. The call page shows
 * the AI disclosure. None of the applicant pages is a tenant admin page
 * or names a funder profile yet.
 */
export interface MandatoryElements {
  /** The privacy notice. */
  readonly privacy: ApprovedText;
  /** The accessibility statement. */
  readonly accessibility: ApprovedText;
  /** The imprint (ADR-037). */
  readonly imprint: ApprovedText;
  /** The terms of use (ADR-037). */
  readonly terms: ApprovedText;
  /** The platform attribution (P-68, R-WL-04). */
  readonly attribution: ApprovedText;
}

/** The mandatory elements from the catalogue. */
function mandatoryElements(): MandatoryElements {
  return Object.freeze({
    privacy: approved("footer.privacy"),
    accessibility: approved("footer.accessibility"),
    imprint: approved("footer.imprint"),
    terms: approved("footer.terms"),
    attribution: approved("footer.attribution"),
  });
}

/**
 * The page footer, a `contentinfo` landmark with every mandatory element.
 *
 * Interim, pending the lead: no shared footer exists in `web/src/core`
 * yet. When one lands, `frame` takes it and this function goes.
 */
export function footer(m: MandatoryElements): HTMLElement {
  // ADR-037: each legal text is a link to its page under `/legal/`.
  const link = (id: string, key: string, text: ApprovedText): HTMLElement =>
    h("p", { id }, [h("a", { href: legalPath(key) ?? "/legal/privacy", "data-mandatory": key }, [text])]);
  return h("footer", { class: "fstp-footer" }, [
    link("footer-privacy", "privacy_notice", m.privacy),
    link("footer-accessibility", "accessibility_statement", m.accessibility),
    link("footer-imprint", "imprint", m.imprint),
    link("footer-terms", "terms_of_use", m.terms),
    h("p", { id: "footer-attribution" }, [m.attribution]),
  ]);
}

/**
 * Starts a page: the document language and title, the navigation, the
 * `main` landmark with its `h1`, the alert region and the footer with
 * its mandatory elements. The page's own content goes into `main` after
 * the alert region. A second call starts again.
 */
export function frame(title: Label): Frame {
  const root = rootElement();
  root.replaceChildren();
  const p = page({ title, documentTitle: t("app.document_title", { page: title }), lang: locale() });
  // The page shell: skip link, top bar, and the sidebar with the site
  // navigation (`docs/design/01-navigation-home.md`, 2026-11-01).
  root.append(...appShell(p.main), footer(mandatoryElements()));
  return { root, main: p.main, heading: p.heading, alerts: p.alert, alert: p.alert.root };
}

/** The steps of a draft proposal, in the order of the `plan-editor` prototype. */
export type ProposalStep = "workspace" | "plan" | "eligibility" | "submit";

const STEPS: readonly (readonly [ProposalStep, (p: string) => string])[] = [
  ["workspace", APP.workspace],
  ["plan", APP.plan],
  ["eligibility", APP.eligibility],
  ["submit", APP.submit],
];

/**
 * The step navigation of a draft proposal, "Proposal steps": its text,
 * the plan, the eligibility statements and the submission, with the
 * current step marked by `aria-current="step"` and its text, never by
 * colour alone (`plan-editor` prototype; R-NF-03).
 */
export function proposalSteps(id: string, current: ProposalStep): HTMLElement {
  return h("nav", { class: "steps-nav", "aria-label": t("steps.label") }, [
    h(
      "ol",
      {},
      STEPS.map(([step, path]) =>
        h("li", {}, [
          h("a", step === current ? { href: path(id), "aria-current": "step" } : { href: path(id) }, [
            t(`steps.${step}`),
            ...(step === current ? [h("span", { class: "sr-only" }, [t("steps.current")])] : []),
          ]),
        ]),
      ),
    ),
  ]);
}

/**
 * Heads a proposal step page "Your proposal" with its formal state beside
 * it (`plan-editor` prototype; I-96). The document title keeps the
 * step's own name.
 */
export function proposalHeading(f: Frame, state: ProposalState): void {
  // In flow, so the heading reads as one line: the live region and the
  // document title name it as "Your proposal (DRAFT)" (R-NF-03).
  f.heading.replaceChildren(t("steps.title"), " ", h("span", { class: "state-name" }, [`(${state})`]));
}

/**
 * Moves focus to the page's `h1`, for a page that replaced the one
 * holding the focus (WCAG 2.2 SC 2.4.3). The heading takes focus from
 * script only, never from the Tab key.
 */
export function focusHeading(f: Frame): void {
  f.heading.focus();
}

// ---------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------

/** The message for a call that gave no value. */
export function failureText(x: Failure): Label {
  switch (x.kind) {
    case "unavailable":
      return t("error.unavailable");
    case "refused":
      if (isSetupRefusal(x.code, x.rule)) {
        // ADR-021: the organisation is still being set up.
        return t("error.setup");
      }
      return x.rule === null || x.rule === ""
        ? t("error.refused")
        : t("error.refused_rule");
    case "step_up":
      return t("error.step_up");
    case "pending":
      return t("error.pending");
    case "failed":
      return x.reason === "network"
        ? t("error.network")
        : x.reason === "request"
          ? t("error.request")
          : t("error.invalid");
  }
}

/** Shows the message of a failed call in the page's alert region. */
export function showFailure(f: Frame, x: Failure): void {
  f.alerts.show([failureText(x), ...(x.kind === "refused" && x.action ? ruleHelp(x.rule) : [])]);
}

/**
 * Runs a page's loading code. A thrown error never leaves the page blank:
 * the alert region says the answer could not be read.
 */
export function run(f: Frame, body: () => Promise<void>): void {
  // The page is marked busy until its reads answered (R-NF-03, lane
  // m4/site scope item 2), so the loading state is spoken and a person
  // never reads a half-built page as the whole one.
  const placeholder = loading(t("app.loading"), 4, { class: "fstp-loading" });
  f.main.append(placeholder);
  body()
    .catch(() => {
      f.alerts.show([t("error.invalid")]);
    })
    .finally(() => {
      placeholder.remove();
    });
}

// ---------------------------------------------------------------------------
// Times
// ---------------------------------------------------------------------------

/**
 * A `time` element for an instant, shown in the IANA zone `zone`. Its
 * `datetime` holds the RFC 3339 instant in UTC. A zone the browser does
 * not know is shown in UTC.
 */
export function instantTime(at: Instant, zone: string): HTMLElement {
  return h("time", { datetime: at.rfc3339 }, [instantWords(at.ms, zone) ?? at.rfc3339]);
}

/** A `time` element for a calendar day, with no time of day (TH-08). */
export function dayTime(d: Day): HTMLElement {
  return h("time", { datetime: d.text }, [dayWords(d.text) ?? d.text]);
}
