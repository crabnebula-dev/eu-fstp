// The onboarding summary, `/app/admin/onboarding/summary` (R-TN-01,
// SoD-07, SoD-14 to SoD-18; M4 design sections 2.2 J0 and 3.5).
//
// It opens with the setup checklist (ADR-026 record of lane L18): each
// item done or not, who does it, and one plain sentence for the next
// step. The second admin is invited from here, since the Administrators
// step opens only after every earlier step. The account numbers of the
// admins are shown in the form `fstp-vault verify-first-admin` takes, so
// the web admin can pass them to the technical admin.
//
// It then lists every step with its status. `#onboarding-complete`
// finishes onboarding (`tenant.complete`). The server completes it only
// when every step is validated and at least two tenant admins have
// verified their identity (SoD-07, Q2). Otherwise the refusal shows in
// the alert. Completing onboarding does not activate the organisation.
//
// `#activation` activates it (`./signatories.ts`): one tenant admin
// requests activation, and a tenant admin other than the requester
// approves it (SoD-18). Each needs a holder of Financial signatory and of
// Legal signatory (SoD-14, SoD-15).

import { h } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { busy, frame, hush, warn } from "../../creator/frame.js";
import { anyObject, call, report } from "../../creator/ops.js";
import { t } from "../i18n.js";
import {
  ONBOARDING_STEPS,
  accountNumber,
  checklist,
  nextOpenStep,
  openableSteps,
  passes,
  readAdmins,
  type ActivationView,
  type AdminRow,
  type ChecklistRow,
  type OnboardingStep,
  type SignatoryRow,
  type StepStatus,
  type StepView,
} from "../model.js";
import { badge, buttonClass, callout, card, linkButton, stepTone } from "../../ui/kit.js";
import { loadSection } from "../../ui/section.js";
import {
  PATHS,
  link,
  loadSteps,
  progressBox,
  sectionWords,
  statusText,
  statusesOf,
  stepName,
  stepNav,
  stepState,
} from "./common.js";
import { activationSection, loadActivation, loadSignatories, signatorySection } from "./signatories.js";

/** The label of a checklist item. */
function itemText(r: ChecklistRow): Label {
  return t.label(`onboarding.checklist.item.${r.item}`);
}

/** The invitation form of the second admin (SoD-07, J0). */
function inviteForm(alert: HTMLElement, reload: () => Promise<void>): HTMLElement {
  const email = h("input", { id: "checklist-invite-email", type: "email", autocomplete: "off", spellcheck: "false" });
  const submit = h("button", { id: "checklist-invite", type: "button", class: buttonClass("primary") }, [
    t.label("onboarding.checklist.invite"),
  ]);
  const status = h("p", { id: "checklist-invite-status", role: "status", class: "fstp-status" });
  submit.addEventListener(
    "click",
    busy(submit, async () => {
      hush(alert);
      const address = email instanceof HTMLInputElement ? email.value.trim() : "";
      if (!/^[^\s@]+@[^\s@]+$/.test(address)) {
        warn(alert, t.label("onboarding.admin.email_invalid"));
        email.focus();
        return;
      }
      const o = await call("tenant.invite_admin", [], { email: address }, anyObject);
      if (report(alert, o)) return;
      if (email instanceof HTMLInputElement) email.value = "";
      status.textContent = t.label("onboarding.admin.invited", { email: address });
      await reload();
    }),
  );
  return h("div", { id: "checklist-invite-form" }, [
    h("div", { class: "fstp-control" }, [
      h("label", { for: "checklist-invite-email" }, [t.label("onboarding.checklist.email")]),
      email,
    ]),
    submit,
    status,
  ]);
}

/** The checklist section of the four reads. */
function checklistSection(
  alert: HTMLElement,
  admins: readonly AdminRow[],
  signatories: readonly SignatoryRow[],
  statuses: Readonly<Record<string, StepStatus>>,
  activation: ActivationView,
  reload: () => Promise<void>,
): HTMLElement {
  const { rows, next } = checklist({ admins, signatories, statuses, activation });
  const list = h(
    "ol",
    { id: "checklist", class: "ui-rows", "aria-labelledby": "checklist-title" },
    rows.map((r) =>
      h("li", { "data-item": r.item, "data-done": r.done ? "true" : "false", "data-actor": r.actor }, [
        h("span", { class: "ui-rows__main" }, [
          h("span", {}, [itemText(r)]),
          ...(r.done || r.actor === "web"
            ? []
            : [
                h("span", { class: "ui-rows__meta" }, [
                  r.actor === "host"
                    ? t.label("onboarding.checklist.by_host")
                    : t.label("onboarding.checklist.by_other"),
                ]),
              ]),
        ]),
        r.done ? badge(t.label("onboarding.checklist.done"), "success") : badge(t.label("onboarding.checklist.todo"), "neutral"),
      ]),
    ),
  );
  const parts: HTMLElement[] = [
    h("h2", { id: "checklist-title" }, [t.label("onboarding.checklist.title")]),
    h("p", {}, [t.label("onboarding.checklist.intro")]),
    list,
  ];
  if (next === null) {
    parts.push(callout("success", [h("p", {}, [t.label("onboarding.checklist.all_done")])], { id: "checklist-next" }));
  } else {
    parts.push(
      callout("info", [h("p", {}, [t.label("onboarding.checklist.next", { text: t.label(`onboarding.checklist.next.${next}`) })])], {
        id: "checklist-next",
        "data-next": next,
      }),
    );
  }
  if (next === "second_admin") parts.push(inviteForm(alert, reload));
  if (next === "steps") {
    const open = openableSteps(statuses);
    const first = open.find((s) => !passes(statuses[s]));
    if (first !== undefined) {
      parts.push(
        h("p", {}, [link(PATHS.step(first), t.label("onboarding.checklist.open_step", { name: stepName(first) }))]),
      );
    }
  }
  // The account numbers, for `fstp-vault verify-first-admin`.
  const numbers = admins.flatMap((a) => {
    const n = accountNumber(a.account);
    return n === null
      ? []
      : [h("li", { "data-account": a.account }, [t.label("onboarding.checklist.account", { handle: a.handle, number: n })])];
  });
  if (numbers.length > 0 && rows.some((r) => r.item === "verified" && !r.done)) {
    parts.push(
      h("h3", { id: "checklist-accounts-title" }, [t.label("onboarding.checklist.accounts")]),
      h("ul", { id: "checklist-accounts", "aria-labelledby": "checklist-accounts-title" }, numbers),
    );
  }
  return h("section", { id: "setup-checklist", "aria-labelledby": "checklist-title" }, parts);
}

/** One read of the summary: its data, or null with the reason in `why`. */
interface Read<T> {
  readonly value: T | null;
  readonly why: HTMLElement;
}

/** Starts `load` once and shares its answer between the parts that need it. */
function share<T>(load: (why: HTMLElement) => Promise<T | null>): () => Promise<Read<T>> {
  const why = h("span", {});
  const p = load(why)
    .catch(() => null)
    .then((value) => ({ value, why }));
  return () => p;
}

/** The data of a shared read for `loadSection`, copying its reason on failure. */
async function take<T>(r: () => Promise<Read<T>>, why: HTMLElement): Promise<T | null> {
  const got = await r();
  if (got.value === null) why.textContent = got.why.textContent;
  return got.value;
}

/** The four reads of the summary. */
interface Reads {
  readonly steps: () => Promise<Read<Map<OnboardingStep, StepView>>>;
  readonly admins: () => Promise<Read<AdminRow[]>>;
  readonly signatories: () => Promise<Read<SignatoryRow[]>>;
  readonly activation: () => Promise<Read<ActivationView>>;
}

/** Starts the four reads at once. */
function startReads(): Reads {
  return {
    steps: share(loadSteps),
    admins: share(async (why) => {
      const o = await call("tenant.list_admins", [], undefined, (v) => readAdmins(v) !== null);
      if (report(why, o) || o.kind !== "done") return null;
      return readAdmins(o.body);
    }),
    signatories: share(loadSignatories),
    activation: share(loadActivation),
  };
}

/** The steps as rows, each with its status in a badge, linked once it can be opened. */
function stepRows(statuses: Readonly<Record<string, StepStatus>>): HTMLElement {
  const open = new Set<string>(openableSteps(statuses));
  return h(
    "ul",
    { id: "onboarding-summary", class: "ui-rows", "aria-labelledby": "summary-title" },
    ONBOARDING_STEPS.map((s, i) => {
      const status = statuses[s];
      const name = t.label("onboarding.step.heading", { n: String(i + 1), name: stepName(s) });
      return h("li", { "data-summary-step": s, "data-status": status ?? "" }, [
        h("span", { class: "ui-rows__main" }, [open.has(s) ? link(PATHS.step(s), name) : h("span", {}, [name])]),
        badge(statusText(status), stepTone(stepState(status))),
      ]);
    }),
  );
}

/**
 * Mounts the onboarding summary.
 *
 * Layout: the page head with the progress bar and the next step, then
 * the stepper beside four cards: the checklist, the steps with Complete
 * onboarding, the signatories and the activation. The four reads start
 * at once, and each card draws as soon as the reads it needs answer. A
 * failed read shows in the cards that need it, each with Try again, and
 * the other cards still draw. The page alert stays for refusals of what
 * the person did.
 */
export function mount(signal?: AbortSignal): void {
  const leave = signal ?? new AbortController().signal;
  const { main, alert } = frame({ title: t.label("onboarding.summary.title"), alertId: "onboarding-error" });
  let nav = stepNav("summary", null);
  let progress = progressBox(null);
  const nextBox = h("div", { class: "ui-page-next" });
  // The heading that `frame` made moves into the page head, under its eyebrow.
  const h1 = main.getElementsByTagName("h1")[0];
  const title = h("div", {}, [h("span", { class: "ui-eyebrow" }, [t.label("onboarding.summary.eyebrow")])]);
  if (h1 !== undefined) title.append(h1);
  const head = h("div", { class: "ui-page-head" }, [title, h("div", { class: "ui-page-head__side" }, [progress, nextBox])]);
  main.prepend(head);

  const checklistBox = h("div", { id: "checklist-box" });
  const stepsBox = h("div", { id: "summary-steps-box" });
  const signatoryBox = h("div", { id: "signatory-box" });
  const activation = h("div", { id: "activation-box" });
  const outcome = h("p", { id: "onboarding-complete-outcome", role: "status", class: "fstp-status" });
  const complete = h("button", { id: "onboarding-complete", type: "button", class: buttonClass("primary") }, [
    t.label("onboarding.summary.complete"),
  ]);
  const stepsCard = card({
    id: "summary-steps",
    title: t.label("onboarding.summary.steps"),
    titleId: "summary-title",
    description: t.label("onboarding.summary.intro"),
    body: [stepsBox],
    footer: [complete, outcome],
  });
  main.append(
    h("div", { class: "ui-wizard" }, [
      nav,
      h("div", {}, [
        card({ id: "summary-checklist", body: [checklistBox] }),
        stepsCard,
        card({ id: "summary-signatories", body: [signatoryBox] }),
        card({ id: "summary-activation", body: [activation] }),
      ]),
    ]),
  );

  const words = sectionWords();
  const draw = async (): Promise<boolean> => {
    const reads = startReads();
    const reload = async (): Promise<void> => {
      await draw();
    };
    // The stepper, the progress bar and the next step follow the steps read.
    void reads.steps().then((r) => {
      if (leave.aborted || r.value === null) return;
      const statuses = statusesOf(r.value);
      const fresh = stepNav("summary", statuses);
      nav.replaceWith(fresh);
      nav = fresh;
      const p = progressBox(statuses);
      progress.replaceWith(p);
      progress = p;
      const next = nextOpenStep(statuses);
      nextBox.replaceChildren(
        next === null
          ? badge(t.label("onboarding.summary.steps_done"), "success")
          : linkButton(PATHS.step(next), t.label("onboarding.summary.continue", { name: stepName(next) }), "primary", {
              id: "summary-continue",
            }),
      );
    });
    const parts = await Promise.all([
      loadSection(checklistBox, {
        signal: leave,
        words,
        lines: 6,
        load: async (why) => {
          const [steps, admins, rows, view] = [
            await take(reads.steps, why),
            await take(reads.admins, why),
            await take(reads.signatories, why),
            await take(reads.activation, why),
          ];
          return steps === null || admins === null || rows === null || view === null ? null : { steps, admins, rows, view };
        },
        render: (d) => [checklistSection(alert, d.admins, d.rows, statusesOf(d.steps), d.view, reload)],
      }),
      loadSection(stepsBox, {
        signal: leave,
        words,
        lines: 9,
        load: (why) => take(reads.steps, why),
        render: (steps) => [stepRows(statusesOf(steps))],
      }),
      loadSection(signatoryBox, {
        signal: leave,
        words,
        lines: 4,
        load: async (why) => {
          const admins = await take(reads.admins, why);
          const rows = admins === null ? null : await take(reads.signatories, why);
          return admins === null || rows === null ? null : { admins, rows };
        },
        render: (d) => [signatorySection(alert, d.admins, d.rows, reload)],
      }),
      loadSection(activation, {
        signal: leave,
        words,
        lines: 3,
        load: async (why) => {
          const admins = await take(reads.admins, why);
          const rows = admins === null ? null : await take(reads.signatories, why);
          const view = rows === null ? null : await take(reads.activation, why);
          return admins === null || rows === null || view === null ? null : { admins, rows, view };
        },
        render: (d) => [activationSection(alert, d.admins, d.view, d.rows, reload)],
      }),
    ]);
    return parts.every((p) => p !== null);
  };
  complete.addEventListener(
    "click",
    busy(complete, async () => {
      hush(alert);
      outcome.removeAttribute("data-outcome");
      outcome.textContent = "";
      const o = await call("tenant.complete", [], {}, anyObject);
      if (report(alert, o)) return;
      outcome.setAttribute("data-outcome", "completed");
      outcome.textContent = t.label("onboarding.summary.completed");
      await draw();
    }),
  );
  void (async () => {
    if (!(await draw()) || leave.aborted) return;
    main.setAttribute("data-ready", "true");
  })();
}
