// The DNS records of the sending domain, one record per row, and the
// check that saves the Domains and email step. The cell never knows the
// SPF and DKIM values to publish, so no row shows an instruction where a
// value belongs: a row shows a value only when the check observed one.
import { h } from "../../core/dom.js";
import { busy, hush, warn } from "../../creator/frame.js";
import { badge } from "../../ui/feedback.js";
import { button } from "../../ui/button.js";
import { t } from "../i18n.js";
import { record } from "../model.js";

export const RECORDS = ["spf", "dkim", "dmarc"] as const;
export type RecordKind = typeof RECORDS[number];
type Result = "found" | "not_found" | "wrong_value" | "unchecked";
interface Observation { readonly status: Result; readonly observed: readonly string[] }
export type Observations = Record<RecordKind, Observation>;

function observation(value: unknown): Observation | null {
  const row = record(value);
  const status = row?.["status"];
  const observed = row?.["observed"];
  if (status !== "found" && status !== "not_found" && status !== "wrong_value" && status !== "unchecked") return null;
  if (!Array.isArray(observed) || !observed.every((s: unknown): s is string => typeof s === "string")) return null;
  return { status, observed };
}

/** The per-record results of a check, or null when the check gave only an overall result. */
export function readRecords(body: unknown): Observations | null {
  const rows = record(record(body)?.["dns_records"]);
  const spf = observation(rows?.["spf"]);
  const dkim = observation(rows?.["dkim"]);
  const dmarc = observation(rows?.["dmarc"]);
  return spf && dkim && dmarc ? { spf, dkim, dmarc } : null;
}

/** The TXT record name of `kind`, or null when the cell has no DKIM selector. */
export function hostFor(kind: RecordKind, domain: string, selector: string | null): string | null {
  switch (kind) {
    case "spf": return domain;
    case "dkim": return selector ? `${selector}._domainkey.${domain}` : null;
    case "dmarc": return `_dmarc.${domain}`;
  }
}

/** Whether `domain` is a host name a person can publish records for. */
export function validDomain(domain: string): boolean {
  const labels = domain.split(".");
  return domain.length <= 253 && labels.length >= 2 && !/^\d+$/.test(labels[labels.length - 1] ?? "") &&
    labels.every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s));
}

/** A host name that may break only after a dot. */
function dotted(text: string): HTMLElement {
  const code = h("code", { class: "dns-text" });
  text.split(".").forEach((part, i, all) => {
    code.append(part + (i < all.length - 1 ? "." : ""));
    if (i < all.length - 1) code.append(h("wbr"));
  });
  return code;
}

export function copy(text: string, label: string, alert: HTMLElement, status: HTMLElement): HTMLElement {
  const failed = (): void => warn(alert, t.label("onboarding.dns.copy_failed"));
  const control = button({
    kind: "action",
    label: t.label("onboarding.dns.copy"),
    variant: "ghost",
    onFailure: failed,
    onPress: async () => {
      hush(alert);
      try {
        await navigator.clipboard.writeText(text);
        status.textContent = t.label("onboarding.dns.copied");
      } catch {
        failed();
      }
    },
  });
  control.setAttribute("aria-label", label);
  return control;
}

function field(label: string, text: string, copyLabel: string | null, alert: HTMLElement, status: HTMLElement): HTMLElement {
  return h("div", { class: "dns-field" }, [
    h("span", { class: "dns-field__label" }, [label]),
    h("div", { class: "dns-field__value" }, [dotted(text), ...(copyLabel === null ? [] : [copy(text, copyLabel, alert, status)])]),
  ]);
}

/** Which records the screen can show: a row needs a known name or a known value. */
export function shownRecords(domain: string, selector: string | null, results: Observations | null): RecordKind[] {
  return RECORDS.filter((kind) => hostFor(kind, domain, selector) !== null || (results?.[kind].observed.length ?? 0) > 0);
}

/** The instructions a colleague receives: each record's name and purpose, without invented values. */
export function instructionsText(domain: string, selector: string | null): string {
  const rows = shownRecords(domain, selector, null).map((kind) => t.label("onboarding.dns.share_row", {
    record: t.label(`onboarding.dns.${kind}`), purpose: t.label(`onboarding.dns.purpose.${kind}`), host: hostFor(kind, domain, selector) ?? "",
  }));
  return [t.label("onboarding.dns.records", { domain }), t.label("onboarding.dns.values_source"), ...rows, t.label("onboarding.dns.propagation")].join("\n\n");
}

/**
 * The record rows. Per-record pills appear only when the check returned
 * per-record results; an overall result is one status line elsewhere.
 */
export function recordList(domain: string, selector: string | null, results: Observations | null, alert: HTMLElement, status: HTMLElement): HTMLElement {
  const rows = shownRecords(domain, selector, results).map((kind) => {
    const name = t.label(`onboarding.dns.${kind}`);
    const host = hostFor(kind, domain, selector);
    const row = results?.[kind] ?? null;
    const head = h("div", { class: "dns-record__head" }, [h("strong", {}, [name])]);
    if (row !== null) {
      const tone = row.status === "found" ? "success" : row.status === "wrong_value" ? "error" : "warning";
      head.append(badge({ tone, text: t.label(`onboarding.dns.${row.status}`) }));
    }
    const parts: HTMLElement[] = [head, h("p", { class: "dns-record__purpose" }, [t.label(`onboarding.dns.purpose.${kind}`)])];
    if (host !== null) parts.push(field(t.label("onboarding.dns.host"), host, t.label("onboarding.dns.copy_host", { record: name }), alert, status));
    for (const value of row?.observed ?? []) {
      const found = row?.status === "found";
      parts.push(field(t.label(found ? "onboarding.dns.value" : "onboarding.dns.observed"), value,
        found ? t.label("onboarding.dns.copy_value", { record: name }) : null, alert, status));
    }
    return h("li", { class: "dns-record", "data-record": kind, ...(row ? { "data-result": row.status } : {}) }, parts);
  });
  return h("ul", { id: "domain-records", class: "dns-records" }, rows);
}

/** A quiet link that copies the instructions for whoever manages the domain. */
export function shareLink(text: string, alert: HTMLElement, status: HTMLElement): HTMLElement {
  const link = h("button", { type: "button", class: "question-link", id: "domain-share" }, [t.label("onboarding.dns.email")]);
  link.addEventListener("click", busy(link, async () => {
    hush(alert);
    try {
      await navigator.clipboard.writeText(text);
      status.textContent = t.label("onboarding.dns.shared");
    } catch {
      warn(alert, t.label("onboarding.dns.copy_failed"));
    }
  }));
  return link;
}
