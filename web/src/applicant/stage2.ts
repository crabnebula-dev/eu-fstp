// Stage 2 (`stage2.view`, `stage2.answer`, `stage2.revise`; R-EV-05,
// TH-08, P-11).
//
// Questions show their authors' pseudonymous handles and the day they
// were asked, never a name and never a time of day. The whole team reads
// them once the proposal has reached stage 2. In STAGE2 the lead answers
// and can submit a revised plan (`planform.ts`): tasks with dated
// milestones, each amount an ADR-006 string. Only the lead answers and
// revises (registry LEAD), so no one else sees those forms.

import { moneyWords, handleNumbers } from "../ui/format.js";
import { h } from "../core/dom.js";
import { call } from "./client.js";
import { loadProposal } from "./load.js";
import { planForm } from "./planform.js";
import { leadActionsOffered, stage2Open, stage2Readable, teamReadsOffered } from "./rules.js";
import { APP, type Frame, dayTime, frame, run, showFailure, t } from "./ui.js";
import { type PlanRead, type Question, decodeAccepted, decodePlan, decodePlanSaved, decodeStage2 } from "./wire.js";
import { type SummaryItem, errorSummary, showFieldError, textArea } from "../ui/form.js";
import { button } from "../ui/button.js";
import { setStatus, statusRegion } from "../ui/feedback.js";
import { section } from "../ui/layout.js";

function questionList(questions: readonly Question[]): HTMLElement {
  const numbers = handleNumbers(questions.map((q) => q.handle));
  if (questions.length === 0) {
    return h("p", {}, [t("stage2.none")]);
  }
  return h(
    "ol",
    { id: "stage2-questions", class: "fstp-list" },
    questions.map((q) =>
      h("li", { "data-handle": q.handle }, [
        h("p", { class: "fstp-meta" }, [t("stage2.from", { n: String(numbers.get(q.handle) ?? 0) }), " ", t("stage2.asked"), " ", dayTime(q.asked)]),
        h("p", { class: "fstp-text" }, [q.text]),
      ]),
    ),
  );
}

function answerForm(f: Frame, id: string, status: HTMLElement): HTMLElement {
  const answer = textArea({ id: "stage2-answer", label: t("stage2.answer"), rows: 10 });
  const send = button({ kind: "submit", id: "stage2-answer-send", label: t("stage2.answer_send"), variant: "primary" });
  const form = h("form", { novalidate: true, "aria-label": t("stage2.answer") }, [answer.root, h("p", {}, [send])]);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    f.alerts.clear();
    const text = answer.control.value;
    if (text.trim() === "") {
      showFieldError(answer.control, answer.error, t("stage2.answer_required"));
      answer.control.focus();
      return;
    }
    showFieldError(answer.control, answer.error, null);
    send.disabled = true;
    setStatus(status, "saving", "");
    run(f, async () => {
      const r = await call("stage2.answer", { proposal: id }, { text }, decodeAccepted);
      send.disabled = false;
      if (!r.ok) {
        setStatus(status, "failed", "");
        showFailure(f, r.failure);
        return;
      }
      setStatus(status, "saved", t("stage2.answer_sent"));
    });
  });
  return form;
}

/**
 * The revision form. It starts from the current plan (`current`), so the
 * lead changes what the answers need instead of typing the plan again.
 * `unread` says the current plan could not be read and the form starts empty.
 */
function revisionForm(f: Frame, id: string, status: HTMLElement, current: PlanRead | null, unread: boolean): HTMLElement {
  const summary = errorSummary("stage2-plan-errors", t("form.errors.heading"));
  const plan = planForm("stage2-plan", current === null ? null : current.tasks);
  const description = textArea({ id: "stage2-plan-description", label: t("plan.description"), rows: 8, ...(current?.text === undefined ? {} : { value: current.text }) });
  const total = h("p", { id: "stage2-plan-total", hidden: true });
  const revise = button({ kind: "submit", id: "stage2-revise", label: t("stage2.revise"), variant: "secondary" });
  const form = h("form", { novalidate: true, "aria-labelledby": "stage2-revision" }, [
    summary.root,
    h("p", {}, [t("stage2.revision.intro")]),
    ...(unread ? [h("p", { id: "stage2-plan-unread", class: "fstp-hint" }, [t("plan.unread")])] : []),
    plan.root,
    description.root,
    h("p", {}, [revise]),
  ]);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    f.alerts.clear();
    const read = plan.read();
    const text = description.control.value;
    const textMessage = text.trim() === "" ? t("plan.description_required") : null;
    showFieldError(description.control, description.error, textMessage);
    const errors: SummaryItem[] = read.ok ? [] : [...read.errors];
    if (textMessage !== null) {
      errors.push({ target: description.control, message: textMessage });
    }
    if (!read.ok || errors.length > 0) {
      summary.show(errors);
      return;
    }
    summary.clear();
    revise.disabled = true;
    setStatus(status, "saving", "");
    run(f, async () => {
      const r = await call(
        "stage2.revise",
        { proposal: id },
        { description: text, tasks: read.tasks },
        decodePlanSaved,
      );
      revise.disabled = false;
      if (!r.ok) {
        setStatus(status, "failed", "");
        showFailure(f, r.failure);
        return;
      }
      setStatus(status, "saved", t("stage2.revised"));
      if (r.value.total === undefined) {
        total.hidden = true;
        total.textContent = "";
      } else {
        total.textContent = t("plan.total", { amount: moneyWords(r.value.total) ?? r.value.total });
        total.hidden = false;
      }
    });
  });
  return section({ titleId: "stage2-revision", title: t("stage2.revision.heading"), body: [form, total] });
}

/** Mounts the stage 2 page of proposal `id`. */
export function mountStage2(id: string): void {
  const f = frame(t("stage2.title"));
  f.main.append(h("p", {}, [h("a", { href: APP.proposal(id) }, [t("proposal.back")])]));
  run(f, async () => {
    // The proposal comes first: stage 2 is read only in the states where
    // its questions can exist, so an earlier state never shows a refusal.
    const p = await loadProposal(f, id);
    if (p === null) {
      return;
    }
    if (!stage2Readable(p.state) || !teamReadsOffered(p.role)) {
      f.main.append(h("p", {}, [t("stage2.closed")]));
      return;
    }
    const s = await call("stage2.view", { proposal: id }, undefined, decodeStage2);
    if (!s.ok) {
      showFailure(f, s.failure);
      return;
    }
    f.main.append(questionList(s.value));
    if (!stage2Open(p.state)) {
      f.main.append(h("p", {}, [t("stage2.answers_closed")]));
      return;
    }
    if (!leadActionsOffered(p.role)) {
      f.main.append(h("p", {}, [t("stage2.lead_answers")]));
      return;
    }
    const held = await call("proposal.get_plan", { proposal: id }, undefined, decodePlan);
    const status = statusRegion({ id: "stage2-status" });
    f.main.append(answerForm(f, id, status), revisionForm(f, id, status, held.ok ? held.value.plan : null, !held.ok), status);
  });
}
