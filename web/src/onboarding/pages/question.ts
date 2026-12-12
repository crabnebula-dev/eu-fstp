// One onboarding question per screen (R-TN-01, SoD-07, SoD-14, SoD-15).
//
// Each screen asks one thing: the question is the heading, one help line,
// one input, one Continue and a quiet Back link. Fixed values are shown
// together on "Already set up for you" screens with one Confirm.
//
// Answers stay in page memory until the last question of a ledger step,
// whose Continue saves that step against the revision read when the
// screen opened. Nothing goes to browser storage. A failed save returns
// to the first question it affects, with the reason beside the input.
import { h } from "../../core/dom.js";
import type { Label } from "../../core/i18n.js";
import { navigate } from "../../core/router.js";
import { busy, frame, go, hush, warn } from "../../creator/frame.js";
import { anyObject, call, report } from "../../creator/ops.js";
import { progressBar, skeleton } from "../../ui/kit.js";
import { button } from "../../ui/button.js";
import { LEGAL_DETAILS_PATH, decodeLegalDetails, legalDetailsBody } from "../../admin/branding/legaldetails.js";
import { t } from "../i18n.js";
import { adminList, forgetAdmins } from "../admins.js";
import {
  CHANNELS_VALUES, accountSet, isOutcome, readAdmins, readSaved, readSignatories, readStep, readVerification, record,
  type AdminRow, type VerificationStatus, type OnboardingStep, type SignatoryRole, type SignatoryRow, type StepView,
} from "../model.js";
import {
  FACT_SCREENS, OPTIONAL, QUESTIONS, SAVES, STEP_OF, affectedQuestion, firstQuestion, following, position, previous,
  lockedBehind, questionPath, redirectFor, type Question,
} from "../questions.js";
import { PATHS, adminLabel, failedRead, readSteps, showInvitation, statusesOf, stepName, verificationLabel } from "./common.js";
import { instructionsText, readRecords, recordList, shareLink, validDomain, type Observations } from "./domain.js";
import { explain, roleName } from "./signatories.js";
import { agreementVersion, outcomeText } from "./step.js";


/** The review and activation page that follows the last question. */
export const REVIEW_PATH = "/app/admin/onboarding/stages/review";

/**
 * The query parameter of a question opened from a Change link of the
 * complete page. The page then walks the questions of that step to its
 * save, and returns to the complete page.
 */
export const CHANGE_PARAM = "change";

/** `path` for a change from the complete page. */
function changePath(path: string): string {
  return `${path}?${CHANGE_PARAM}=1`;
}

type Answer = string | readonly string[];

/** Answers given on this page load. A reload starts from the saved values. */
const answers = new Map<Question, Answer>();

/** A save failure to show on the question it sent the person back to. */
let pending: { readonly q: Question; readonly message: string; readonly code: string } | null = null;

const text = (q: Question): string => {
  const a = answers.get(q);
  return typeof a === "string" ? a : "";
};
const list = (q: Question): readonly string[] => {
  const a = answers.get(q);
  return Array.isArray(a) ? a : [];
};
const answered = (q: Question): boolean =>
  FACT_SCREENS.has(q) || q === "records" || q === "invite" || (typeof answers.get(q) === "string" ? text(q) !== "" : list(q).length > 0);

function strings(v: unknown): string[] {
  return Array.isArray(v) ? (v as unknown[]).filter((x): x is string => typeof x === "string") : [];
}

/** Fills answers not given on this load from the saved values. */
function seed(steps: ReadonlyMap<OnboardingStep, StepView>, legal: Readonly<Record<string, string>>): void {
  const put = (q: Question, v: unknown): void => {
    if (!answers.has(q) && typeof v === "string" && v !== "") answers.set(q, v);
  };
  const org = steps.get("organisation")?.values ?? {};
  put("name", legal["legal_name"]);
  put("address", legal["address"]);
  put("privacy", org["data_protection_contact"] ?? legal["privacy_contact"]);
  if (!answers.has("signers") && strings(org["signatories"]).length > 0) answers.set("signers", strings(org["signatories"]));
  put("domain", steps.get("domains_and_email")?.values?.["sending_domain"]);
  const inference = steps.get("inference")?.values ?? {};
  put("provider", inference["provider"]);
  put("model", inference["primary"]);
  if (!answers.has("fallbacks") && strings(inference["fallbacks"]).length > 0) answers.set("fallbacks", strings(inference["fallbacks"]).join("\n"));
}

export async function legalRead(): Promise<Record<string, string> | null> {
  try {
    const response = await fetch(LEGAL_DETAILS_PATH, { credentials: "same-origin", cache: "no-store", redirect: "error" });
    if (!response.ok) return null;
    const raw: unknown = await response.json();
    return record(raw) === null ? null : decodeLegalDetails(raw);
  } catch { return null; }
}

/** Why a save stopped: a message and where it belongs. */
interface Stop { readonly q: Question; readonly message: string; readonly code: string }

/** Writes the legal details from the answers, keeping the fields other settings pages own. */
async function legalSave(original: Readonly<Record<string, string>>, alert: HTMLElement): Promise<Stop | "saved" | "reported"> {
  const changes: Record<string, string> = {};
  const wanted: Record<string, string> = {
    legal_name: text("name"), address: text("address").split(/\r?\n/).map((s) => s.trim()).filter((s) => s !== "").join(", "),
    privacy_contact: text("privacy"),
  };
  for (const [key, value] of Object.entries(wanted)) if (value !== (original[key] ?? "")) changes[key] = value;
  if (!Object.keys(changes).length) return "saved";
  const latest = await legalRead();
  if (latest === null) return { q: "signers", message: t.label("onboarding.stage.legal_read"), code: "legal_read" };
  if (Object.keys(changes).some((key) => (latest[key] ?? "") !== (original[key] ?? "") && latest[key] !== changes[key])) {
    return { q: "name", message: t.label("onboarding.stage.changed"), code: "changed" };
  }
  const { body } = legalDetailsBody({ ...latest, ...changes });
  if (body === null) return { q: "name", message: t.label("onboarding.stage.legal_invalid"), code: "legal_details" };
  return report(alert, await call("tenant.set_legal_details", [], body, anyObject)) ? "reported" : "saved";
}

/** The values a step sends from the answers, or why it cannot be sent. */
function stepValues(step: OnboardingStep, view: StepView, admins: readonly AdminRow[]): { ok: Record<string, unknown> } | { problem: Label } {
  switch (step) {
    case "organisation": {
      const signatories = accountSet(list("signers"));
      return signatories === null ? { problem: t.label("onboarding.values_invalid") } : { ok: { data_protection_contact: text("privacy"), signatories } };
    }
    case "agreements": {
      const a = view.accepted;
      const dpa = agreementVersion(a?.["dpa"]);
      const saas = agreementVersion(a?.["saas_terms"]);
      const sub = agreementVersion(a?.["sub_processors"]);
      if (dpa === null || saas === null || sub === null) return { problem: t.label("onboarding.agreements.not_recorded") };
      return { ok: { dpa, saas_terms: saas, sub_processors: sub } };
    }
    case "branding": return { ok: { package: "default" } };
    case "domains_and_email": return { ok: { sending_domain: text("domain") } };
    case "identity": return { ok: { p18: ["document_upload"], p45: "tenant_registration" } };
    case "inference":
      // The fallbacks are an ordered list, not a set: the order is the person's.
      return { ok: { fallbacks: text("fallbacks").split("\n").map((x) => x.trim()).filter((x) => x !== ""), primary: text("model"), provider: text("provider") } };
    case "payments": return { ok: { bank_interface: "not_connected" } };
    case "channels": return { ok: { ...CHANNELS_VALUES } };
    case "administrators": {
      const set = accountSet(admins.map((a) => a.account));
      return set === null ? { problem: t.label("onboarding.values_invalid") } : { ok: { admins: set } };
    }
  }
}

/**
 * Saves `saving` in server order, each against the revision read now,
 * after checking that nobody changed it since the screen opened.
 */
async function saveSteps(
  saving: readonly OnboardingStep[], steps: Map<OnboardingStep, StepView>, admins: readonly AdminRow[], alert: HTMLElement, signal?: AbortSignal,
): Promise<Stop | "saved" | "reported"> {
  for (const s of saving) {
    const view = steps.get(s);
    if (!view || view.status === "skipped") continue;
    const data = stepValues(s, view, admins);
    if ("problem" in data) return { q: affectedQuestion(s, "invalid_values"), message: data.problem, code: "invalid_values" };
    if (s === "payments") {
      const config = await call("tenant.settings", [], undefined, (v) => record(v) !== null);
      if (report(alert, config) || config.kind !== "done") return "reported";
      if (record(config.body)?.["p20"] !== "record_only" && report(alert, await call("tenant.set_payment_mode", [], { value: "record_only" }, anyObject))) return "reported";
    }
    const read = await call("tenant.get_step", [s], undefined, (v) => readStep(v)?.step === s);
    if (report(alert, read) || read.kind !== "done" || signal?.aborted) return "reported";
    const base = readStep(read.body);
    if (!base) return "reported";
    if (JSON.stringify(base.values) !== JSON.stringify(view.values)) return { q: affectedQuestion(s, "changed"), message: t.label("onboarding.stage.changed"), code: "changed" };
    const saved = await call("tenant.save_step", [s], { base: base.revision, values: data.ok }, (v) => readSaved(v) !== null);
    if (report(alert, saved) || saved.kind !== "done") return "reported";
    const latest = readStep(saved.body);
    if (latest) steps.set(s, latest);
    const code = readSaved(saved.body)?.outcome ?? "invalid_values";
    if (code !== "validated") {
      const message = code !== "invalid_values" && isOutcome(code) ? outcomeText(code) : t.label(`onboarding.invalid.${s}`);
      return { q: affectedQuestion(s, code), message, code };
    }
  }
  return "saved";
}

function textInput(q: Question, name: string, attrs: Readonly<Record<string, string>> = {}): HTMLInputElement | HTMLTextAreaElement {
  const multi = q === "address" || q === "fallbacks";
  const el = h(multi ? "textarea" : "input", {
    id: `question-${q}`, name, ...(multi ? { rows: "4" } : { type: "text" }), spellcheck: "false",
    "aria-labelledby": "question-title", "aria-describedby": "question-help", ...attrs,
  });
  const control = el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement ? el : document.createElement("input");
  control.value = text(q);
  return control;
}

function choice(kind: "radio" | "checkbox", name: string, value: string, label: string, hint: string, checked: boolean): HTMLElement {
  const id = `question-${name}-${value}`;
  return h("div", { class: "fstp-check" }, [
    h("input", { id, type: kind, name, value, checked, "aria-describedby": id + "-hint" }),
    h("div", {}, [h("label", { for: id }, [label]), h("small", { id: id + "-hint" }, [hint])]),
  ]);
}

function facts(rows: readonly HTMLElement[]): HTMLElement {
  return h("ul", { class: "question-facts", id: "question-facts" }, rows.map((row) => h("li", {}, [row])));
}

const TEXT_FIELDS: Readonly<Partial<Record<Question, readonly [string, Readonly<Record<string, string>>]>>> = {
  name: ["legal_name", { autocomplete: "organization" }],
  address: ["address", { autocomplete: "street-address" }],
  privacy: ["data_protection_contact", { autocomplete: "off" }],
  domain: ["sending_domain", { autocomplete: "off", inputmode: "url", placeholder: "calls.example.org" }],
  provider: ["provider", { autocomplete: "off" }],
  model: ["primary", { autocomplete: "off" }],
  fallbacks: ["fallbacks", { autocomplete: "off" }],
};

const CHOICES = ["fstp-group", "question-choices"].join(" ");

const NEEDS_ADMINS: ReadonlySet<Question> = new Set<Question>(["invite", "signers", "financial", "legal"]);

/** Mounts question `q`. */
export function mountQuestion(q: Question, signal?: AbortSignal): void {
  const { main, alert } = frame({ title: t.label(`onboarding.q.${q}`), alertId: "onboarding-error" });
  const title = main.getElementsByTagName("h1")[0];
  title?.setAttribute("id", "question-title");
  main.classList.add("question-page");
  // A change from the complete page is one answer, not a step of the flow.
  if (!new URLSearchParams(location.search).has(CHANGE_PARAM)) main.prepend(progressBar(position(q), QUESTIONS.length,
    t.label("onboarding.q.of", { n: String(position(q)), total: String(QUESTIONS.length) }), "onboarding-progress"));
  const help = h("p", { class: "question-help", id: "question-help" }, [t.label(`onboarding.q.${q}.help`)]);
  const body = h("div", { class: "question-body", id: "onboarding-body" }, [skeleton(2)]);
  // One node, so drawing again never repeats it.
  const confirmHelp = h("span", {}, [" ", t.label("onboarding.q.confirm_help")]);
  main.append(help, body);
  const before = previous(q);
  const changing = new URLSearchParams(location.search).has(CHANGE_PARAM);
  const back = h("a", { href: changing ? PATHS.summary : before ? questionPath(before) : PATHS.summary, id: "onboarding-back", class: "question-back" }, [t.label("onboarding.back")]);

  const draw = async (): Promise<void> => {
    body.replaceChildren(skeleton(2));
    const read = await readSteps();
    if (signal?.aborted) return;
    if ("error" in read) { failedRead(body, read.error, draw); return; }
    const steps = read.value;
    let admins: AdminRow[] = [];
    let invited = false;
    if (NEEDS_ADMINS.has(q)) {
      const o = await adminList();
      if (signal?.aborted) return;
      if (o.kind !== "done") { failedRead(body, o, draw); return; }
      admins = readAdmins(o.body) ?? [];
      invited = admins.length > 1 || record(o.body)?.["invitation_open"] === true;
    }
    let legal: Record<string, string> = {};
    if (STEP_OF[q] === "organisation") {
      const got = await legalRead();
      if (signal?.aborted) return;
      if (got === null) { failedRead(body, { kind: "failed", reason: "network" }, draw); return; }
      legal = got;
    }
    let holders: SignatoryRow[] = [];
    if (q === "financial" || q === "legal") {
      const o = await call("tenant.list_signatories", [], undefined, (v) => readSignatories(v) !== null);
      if (signal?.aborted) return;
      if (o.kind !== "done") { failedRead(body, o, draw); return; }
      holders = readSignatories(o.body) ?? [];
    }
    seed(steps, legal);
    // R-TN-01: a link straight to a question of a later step shows that
    // question's heading and help, says in words what opens it, and leads
    // to the earlier step. It shows no form, since the cell refuses a save
    // while the step is locked.
    const behind = changing ? null : lockedBehind(q, statusesOf(steps));
    if (behind !== null) {
      // While the question is locked there is nothing to confirm yet.
      const step = stepName(behind);
      body.replaceChildren(
        h("p", { id: "onboarding-locked", "data-step": behind }, [t.label("onboarding.q.locked", { step })]),
        h("div", { class: "question-actions" }, [
          button({ kind: "link", id: "onboarding-locked-go", href: questionPath(firstQuestion(behind)), label: t.label("onboarding.q.locked_go", { step }), variant: "primary" }),
        ]),
      );
      return;
    }
    // A change from the complete page edits one saved answer of an active
    // organisation, so it opens that question as it is.
    // A screen of facts asks to confirm them, once it opens.
    if (FACT_SCREENS.has(q)) help.append(confirmHelp);
    const target = changing ? null : redirectFor(q, statusesOf(steps), answered);
    if (target !== null && target !== q) { navigate(questionPath(target), { replace: true }); return; }

    const form = h("form", { id: "onboarding-form", class: "question-form", "data-question": q, novalidate: true });
    const outcome = h("p", { id: "onboarding-outcome", role: "status", class: "question-outcome" });
    const fail = (message: string, code: string): void => {
      outcome.textContent = message;
      outcome.setAttribute("data-outcome", code);
    };
    const clear = (): void => {
      hush(alert);
      outcome.replaceChildren();
      outcome.removeAttribute("data-outcome");
    };
    const primary = button({ kind: "submit", id: "onboarding-save", label: t.label(FACT_SCREENS.has(q) ? "onboarding.q.confirm" : "onboarding.continue"), variant: "primary" });
    // A change from the complete page goes on to the step's save, then back.
    const next = (): void => {
      const after = following(q);
      if (changing) go(SAVES[q] !== undefined || after === undefined || after === null ? PATHS.summary : changePath(questionPath(after)));
      else go(after ? questionPath(after) : REVIEW_PATH);
    };
    const stopped = (stop: Stop | "saved" | "reported"): boolean => {
      if (stop === "saved") return false;
      if (stop === "reported") return true;
      if (stop.q === q) fail(stop.message, stop.code);
      else { pending = stop; go(questionPath(stop.q)); }
      return true;
    };
    const save = async (): Promise<boolean> => {
      const saving = SAVES[q];
      if (saving === undefined) return true;
      if (q === "signers" && stopped(await legalSave(legal, alert))) return false;
      return !stopped(await saveSteps(saving, steps, admins, alert, signal));
    };
    let content: HTMLElement[] = [];
    // A quiet second way on, shown beside the primary action.
    let aside: HTMLElement[] = [];
    let focus: HTMLElement = primary;
    let submit: () => Promise<void> = async () => { if (await save()) next(); };

    const field = TEXT_FIELDS[q];
    if (field !== undefined) {
      const input = textInput(q, field[0], field[1]);
      content = [input];
      focus = input;
      input.addEventListener("input", clear);
      submit = async () => {
        const value = q === "domain" ? input.value.trim().toLowerCase() : input.value.trim();
        if (value === "" && !OPTIONAL.has(q)) { fail(t.label("onboarding.q.required"), "required"); input.focus(); return; }
        if (q === "domain" && !validDomain(value)) { fail(t.label("onboarding.dns.invalid"), "invalid_values"); input.focus(); return; }
        answers.set(q, value);
        if (await save()) next();
      };
    }

    switch (q) {
      case "verify": {
        // Verification is started here and never blocks the questions.
        const o = await call("me.get_verification", [], undefined, (v) => readVerification(v) !== null);
        if (signal?.aborted) return;
        if (o.kind !== "done") { failedRead(body, o, draw); return; }
        const status = h("p", { id: "verify-status", class: "question-status" });
        const later = h("button", { type: "button", class: "question-link", id: "verify-later" }, [t.label("onboarding.q.verify.later")]);
        later.addEventListener("click", next);
        const show = (v: VerificationStatus): void => {
          status.setAttribute("data-status", v);
          if (v === "pending") status.replaceChildren(t.label("onboarding.identity_page.pending"), " ", t.label("onboarding.identity_page.pending_next"));
          else status.replaceChildren(t.label("onboarding.q.verify.status"), ": ", t.label(`onboarding.q.verify.${v}`), ".");
          content = [status];
          if (v === "unverified") aside = [later];
          else later.remove();
          primary.textContent = t.label(v === "unverified" ? "onboarding.identity_page.verify" : "onboarding.continue");
          submit = v === "unverified"
            ? async () => {
              const begun = await call("me.begin_verification", [], {}, anyObject);
              if (report(alert, begun)) return;
              show("pending");
              place();
              primary.focus();
            }
            : async () => next();
        };
        show(readVerification(o.body) ?? "unverified");
        break;
      }
      case "invite": {
        const status = h("p", { id: "checklist-invite-status", class: "question-status" });
        const ask = (): void => {
          const email = h("input", { id: "checklist-invite-email", name: "email", type: "email", autocomplete: "off", spellcheck: "false",
            "aria-labelledby": "question-title", "aria-describedby": "question-help" });
          email.addEventListener("input", clear);
          content = [email];
          focus = email;
          submit = async () => {
            const address = email instanceof HTMLInputElement ? email.value.trim() : "";
            if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)) { fail(t.label("onboarding.admin.email_invalid"), "invalid_values"); email.focus(); return; }
            const o = await call("tenant.invite_admin", [], { email: address }, anyObject);
            if (report(alert, o)) return;
            forgetAdmins();
            sent(t.label("onboarding.admin.invited", { email: address }));
            place();
            showInvitation(status, address);
            primary.focus();
          };
        };
        const sent = (line: string): void => {
          status.textContent = line;
          const again = h("button", { type: "button", class: "question-link", id: "invite-another" }, [t.label("onboarding.stage.another_invite")]);
          again.addEventListener("click", () => { clear(); status.replaceChildren(); ask(); place(); focus.focus(); });
          content = [status, again];
          focus = primary;
          submit = async () => next();
        };
        if (invited) sent(t.label(admins.length > 1 ? "onboarding.stage.joined" : "onboarding.stage.invitation_open"));
        else ask();
        break;
      }
      case "signers": {
        const chosen = new Set(list("signers").length > 0 ? list("signers") : admins.filter((a) => a.current || admins.length === 1).map((a) => a.account));
        const group = h("fieldset", { class: CHOICES, "aria-labelledby": "question-title", "aria-describedby": "question-help" },
          admins.map((a) => choice("checkbox", "signatories", a.account, adminLabel(a.account, admins), verificationLabel(a), chosen.has(a.account))));
        content = admins.length === 0 ? [h("p", {}, [t.label("onboarding.organisation.no_admins")])] : [group];
        focus = group.querySelector("input") ?? primary;
        group.addEventListener("change", clear);
        submit = async () => {
          const picked = Array.from(group.querySelectorAll("input")).filter((el) => el instanceof HTMLInputElement && el.checked).map((el) => (el as HTMLInputElement).value);
          if (picked.length === 0) { fail(t.label("onboarding.q.signers.required"), "required"); return; }
          answers.set("signers", picked);
          if (await save()) next();
        };
        break;
      }
      case "agreed": {
        const rows: HTMLElement[] = [];
        const agreements = steps.get("agreements");
        if (agreements && agreements.status !== "skipped") {
          let missing = false;
          for (const key of ["saas_terms", "dpa", "sub_processors"]) {
            const version = agreementVersion(agreements.accepted?.[key]);
            if (version === null) missing = true;
            rows.push(h("span", {}, [t.label(`onboarding.agreements.${key}`), ": ",
              version === null ? t.label("onboarding.agreements.none") : t.label("onboarding.agreements.version", { version })]));
          }
          // Never send a version the platform did not record: say why instead.
          if (missing && agreements.status !== "validated") {
            primary.setAttribute("disabled", "");
            fail(t.label("onboarding.outcome.agreements_not_recorded"), "agreements_not_recorded");
          }
        }
        rows.push(h("span", {}, [t.label("onboarding.branding.fact"), " ", h("a", { href: "/app/admin/branding" }, [t.label("onboarding.branding.manage")])]));
        content = [facts(rows)];
        break;
      }
      case "identity":
        content = [facts([h("span", {}, [t.label("onboarding.identity.method")])])];
        break;
      case "platform":
        content = [facts([h("span", {}, [t.label("onboarding.payments.fact")]), h("span", { id: "ob-channels-email" }, [t.label("onboarding.channels.email")])])];
        break;
      case "records": {
        const domain = text("domain");
        const view = steps.get("domains_and_email");
        let selector = view?.dkimSelector ?? null;
        let base = view?.revision ?? "";
        let results: Observations | null = null;
        let passed = view?.status === "validated" && view.values?.["sending_domain"] === domain;
        const status = h("p", { id: "dns-status", role: "status", class: "question-status" });
        const copied = h("p", { id: "dns-copied", role: "status", class: "question-note" });
        const rows = h("div");
        const paint = (): void => {
          rows.replaceChildren(recordList(domain, selector, results, alert, copied));
          primary.textContent = t.label(passed ? "onboarding.continue" : "onboarding.dns.check");
        };
        if (passed) status.textContent = t.label("onboarding.dns.found_all");
        title?.replaceChildren(t.label("onboarding.q.records.domain", { domain }));
        content = [h("p", { class: "question-note" }, [t.label("onboarding.dns.values_source")]), rows, status,
          shareLink(instructionsText(domain, selector), alert, copied), copied];
        paint();
        submit = async () => {
          if (passed) { next(); return; }
          status.textContent = t.label("onboarding.dns.checking");
          const response = await call("tenant.save_step", ["domains_and_email"], { base, values: { sending_domain: domain } }, (v) => {
            const raw = record(v);
            const step = readStep(v);
            return step?.step === "domains_and_email" && step.outcome !== null &&
              (raw?.["dkim_selector"] === undefined || typeof raw["dkim_selector"] === "string") &&
              (raw?.["dns_records"] === undefined || readRecords(raw) !== null);
          });
          if (signal?.aborted) return;
          if (response.kind !== "done") { status.replaceChildren(); report(alert, response); return; }
          const updated = readStep(response.body);
          if (updated === null) return;
          base = updated.revision;
          if (updated.values?.["sending_domain"] !== domain) { status.replaceChildren(); warn(alert, t.label("onboarding.dns.changed")); return; }
          if (updated.outcome === "invalid_values") { pending = { q: "domain", message: t.label("onboarding.dns.invalid"), code: "invalid_values" }; go(questionPath("domain")); return; }
          results = readRecords(response.body);
          const configured = record(response.body)?.["dkim_selector"];
          selector = typeof configured === "string" ? configured : null;
          passed = updated.status === "validated" && updated.outcome === "validated";
          status.textContent = t.label(passed ? "onboarding.dns.found_all" : "onboarding.dns.missing_all");
          status.setAttribute("data-outcome", updated.outcome ?? "");
          paint();
          primary.focus();
        };
        break;
      }
      case "financial":
      case "legal": {
        const role: SignatoryRole = q === "financial" ? "financial_signatory" : "legal_signatory";
        const held = holders.filter((r) => r.role === role);
        const eligible = admins.filter((a) => !a.current && !held.some((r) => r.account === a.account));
        let group: HTMLElement | null = null;
        if (held.length > 0) {
          content = [h("p", { id: "question-holders", class: "question-status" }, [
            t.label("onboarding.q.role.held", { who: held.map((r) => adminLabel(r.account, admins)).join(", "), role: roleName(role) })])];
        } else if (eligible.length > 0) {
          group = h("fieldset", { class: CHOICES, "aria-labelledby": "question-title", "aria-describedby": "question-help" },
            eligible.map((a) => choice("radio", "signatory", a.account, adminLabel(a.account, admins), verificationLabel(a), false)));
          group.addEventListener("change", clear);
          content = [group];
          focus = group.querySelector("input") ?? primary;
        } else {
          content = [h("p", { id: "question-holders", class: "question-status" }, [t.label("onboarding.q.role.wait")])];
        }
        submit = async () => {
          const picked = group === null ? null : Array.from(group.querySelectorAll("input")).find((el) => el instanceof HTMLInputElement && el.checked);
          if (picked instanceof HTMLInputElement) {
            const o = await call("tenant.grant_signatory", [], { account: picked.value, role }, anyObject);
            if (explain(alert, o)) return;
          }
          if (await save()) next();
        };
        break;
      }
      case "name": case "address": case "privacy": case "domain": case "provider": case "model": case "fallbacks":
        break;
    }

    const footer = h("div", { class: "question-actions" }, [primary, ...aside, back]);
    const place = (): void => form.replaceChildren(...content, alert, outcome, footer);
    place();
    body.replaceChildren(form);
    if (pending?.q === q) { fail(pending.message, pending.code); pending = null; }
    const run = busy(primary, async () => { clear(); await submit(); });
    form.addEventListener("submit", (event) => { event.preventDefault(); run(); });
    main.setAttribute("data-ready", "true");
    focus.focus();
  };
  void draw();
}
