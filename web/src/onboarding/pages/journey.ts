// The onboarding overview: the stage list and one Continue that resumes at
// the first question still to answer. The server remains authoritative
// about each underlying step.
import { h } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { frame } from "../../creator/frame.js";
import { skeleton } from "../../ui/kit.js";
import { badge } from "../../ui/feedback.js";
import { button, buttonGroup } from "../../ui/button.js";
import { t } from "../i18n.js";
import { adminList } from "../admins.js";
import { STAGES, stageDone, stageEntry, type Stage } from "../journey.js";
import { readActivation, readAdmins, readVerification, record, type VerificationStatus } from "../model.js";
import { questionPath, resumeAt } from "../questions.js";
import { call } from "../../creator/ops.js";
import { failedRead, readSteps, statusesOf } from "./common.js";
import { REVIEW_PATH } from "./question.js";
import { memberNames } from "./people.js";
import { stateText } from "./signatories.js";

const title = (stage: Stage): Label => t.label(`onboarding.stage.${stage}`);

/** Where a person checks or starts their own identity verification. */
const IDENTITY_PATH = "/app/me/identity";

/** The pill of the person's own verification. */
function verificationPill(v: VerificationStatus): HTMLElement {
  return badge({ tone: v === "verified" ? "success" : v === "pending" ? "info" : "neutral", text: t.label(`onboarding.q.verify.${v}`) });
}

/** One summary row: the whole width is the link, its status pill sits on the right before a chevron. */
function row(href: string, text: Label, pill: HTMLElement, attrs: Readonly<Record<string, string>>): HTMLElement {
  return h("li", attrs, [h("a", { href, class: "onboarding-row" }, [h("span", {}, [text]), pill])]);
}

/** One quiet read-only row of an active organisation: the step and its pill, no link. */
export function quietRow(text: Label, pill: HTMLElement, attrs: Readonly<Record<string, string>>): HTMLElement {
  return h("li", attrs, [h("span", { class: "onboarding-quiet" }, [h("span", {}, [text]), pill])]);
}

/** The one Continue of the overview, at the end of the card. */
function continueRow(href: string, label: Label): HTMLElement {
  return buttonGroup({ align: "end", buttons: [button({ kind: "link", id: "summary-continue", href, label, variant: "primary" })] });
}

export function overview(signal?: AbortSignal): void {
  const { main } = frame({ title: t.label("onboarding.summary.title"), alertId: "onboarding-error" });
  const card = h("section", { class: "portal-card", id: "onboarding-steps" }, [skeleton(4)]);
  const intro = h("p", { class: "portal-intro" });
  main.append(intro, card);
  const draw = async (): Promise<void> => {
    card.replaceChildren(skeleton(4));
    // One vault-charged read per view: the shared admin list (H-07).
    const [steps, people, activation, own] = await Promise.all([
      readSteps(), adminList(), call("tenant.get_activation", [], undefined, (v) => readActivation(v) !== null),
      call("me.get_verification", [], undefined, (v) => readVerification(v) !== null),
    ]);
    if (signal?.aborted) return;
    if ("error" in steps) { failedRead(card, steps.error, draw); return; }
    if (people.kind !== "done") { failedRead(card, people, draw); return; }
    if (activation.kind !== "done") { failedRead(card, activation, draw); return; }
    const admins = readAdmins(people.body) ?? [];
    const invited = admins.length > 1 || record(people.body)?.["invitation_open"] === true;
    const view = readActivation(activation.body);
    const requested = view?.state !== "not_requested";
    const done = (s: Stage): boolean => stageDone(s, steps.value, invited, requested);
    const next = STAGES.find((s) => !done(s));
    const statusOf = (stage: Stage): "done" | "current" | "later" => done(stage) ? "done" : stage === next ? "current" : "later";
    const pill = (status: "done" | "current" | "later"): HTMLElement =>
      badge({ tone: status === "done" ? "success" : status === "current" ? "info" : "neutral", text: t.label(`onboarding.stage.status.${status}`) });
    // The person's own verification is shown, never required here.
    const verification: VerificationStatus | null = own.kind === "done" ? readVerification(own.body) : null;
    if (view !== null && view.state === "active") {
      // Active: a done state, the steps as a quiet list, and the way home. No setup call to action.
      const names = await memberNames();
      if (signal?.aborted) return;
      intro.replaceChildren();
      intro.hidden = true;
      // Onboarding is complete once the organisation is active.
      const heading = main.querySelector("h1");
      if (heading !== null) heading.textContent = t.label("onboarding.summary.complete_title");
      card.classList.add("onboarding-done");
      card.replaceChildren(
        h("h2", {}, [t.label("onboarding.summary.active_title")]),
        h("p", { id: "activation-state", "data-state": view.state }, [stateText(view, admins, names, true)]),
        h("ol", { class: "onboarding-rows" }, STAGES.map((stage) => quietRow(title(stage), pill(statusOf(stage)), { "data-stage": stage, "data-status": statusOf(stage) }))),
        continueRow("/app/", t.label("onboarding.review.home")),
      );
      main.setAttribute("data-ready", "true");
      return;
    }
    intro.hidden = false;
    intro.replaceChildren(t.label("onboarding.stage.summary_intro"));
    const rows = STAGES.map((stage) => row(stageEntry(stage), title(stage), pill(statusOf(stage)), { "data-stage": stage, "data-status": statusOf(stage) }));
    const resume = resumeAt(statusesOf(steps.value), invited, verification);
    const target = next === "review" || resume === null ? REVIEW_PATH : questionPath(resume);
    // The identity row has the shape of the step rows: the whole width links to the identity page.
    const identity = verification === null ? [] : [row(IDENTITY_PATH, t.label("onboarding.q.verify.status"), verificationPill(verification), { id: "onboarding-identity", "data-status": verification })];
    card.replaceChildren(h("h2", {}, [t.label("onboarding.nav")]), h("ol", { class: "onboarding-rows" }, [...identity, ...rows]),
      continueRow(target, t.label(next === undefined ? "onboarding.stage.review" : "onboarding.continue")));
    main.setAttribute("data-ready", "true");
  };
  void draw();
}
