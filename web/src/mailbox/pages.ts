// The mailbox page `/app/mailbox` and the prepared action page
// `/app/pending/{id}` (lane m6/mailbox, `docs/handoff/mailbox-design.md`
// sections 1 to 4).
//
// The mailbox lists the caller's work first, then the notices. Each item
// is a catalogue label built from its kind and ids, and one link to the
// page where the work happens. Nothing the server sends is shown as
// text, only ids, so no proposal content reaches this page (I-27).
//
// The prepared action page shows one action an agent prepared (I-85):
// its operation name, the canonical request exactly as a confirmation
// replays it, as untrusted plain text (TW-9), and its expiry. Confirm
// sends the digest the person saw and runs the step-up dialog of the
// creator pages; Discard closes it. Every element is built with `h`, so
// no string reaches an HTML parser (ADR-014).

import { dayWords as formatDay } from "../ui/format.js";
import { dayTime, frame, run, showFailure, type Frame } from "../applicant/ui.js";
import { dayOf as calendarDay } from "../applicant/wire.js";
import type { Failure } from "../applicant/client.js";
import { createApi, type ApiClient, type ApiOutcome } from "../core/api.js";
import { type Child, h } from "../core/dom.js";
import { createI18n, type I18n, type Label } from "../core/i18n.js";
import { anyObject, call as command } from "../creator/ops.js";
import { OPERATIONS, VALIDATORS } from "../gen/api.js";
import { MAILBOX_LABELS } from "./messages.en.js";
import { type MailMessage, type Mailbox, MAILBOX_PATHS, dayOf, labelArgs, messageKey, readMailbox, split } from "./model.js";
import { programmeNames } from "../home/titles.js";
import { button } from "../ui/button.js";
import { type EmptyStateOptions, countBadge, emptyState } from "../ui/feedback.js";
import { type ResourceItemProps, resourceList } from "../ui/list.js";

let catalogue: I18n | null = null;

/** The mailbox interface string `id`. */
export function mailboxLabel(id: string, args?: Readonly<Record<string, string>>): Label {
  catalogue ??= createI18n({ catalogues: [{ locale: "en", labels: MAILBOX_LABELS, approved: {} }], locale: "en" });
  return catalogue.label(id, args);
}

let client: ApiClient | null = null;

function api(): ApiClient {
  client ??= createApi({ fetch: (input, init) => globalThis.fetch(input, init) });
  return client;
}

type Read<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly failure: Failure };

function failureOf(o: ApiOutcome): Failure {
  switch (o.kind) {
    case "refused":
      return { kind: "refused", code: o.code, rule: o.rule };
    case "failed":
      return { kind: "failed", reason: o.reason };
    case "step_up_required":
    case "strong_method_required":
      return { kind: "step_up" };
    case "pending":
      return { kind: "pending" };
    default:
      return { kind: "failed", reason: "invalid_response" };
  }
}

/** Calls read `name` and decodes its reply through the generated validator and `decode`. It never throws. */
async function read<T>(name: "me.mailbox" | "pending.list", decode: (v: unknown) => T | null): Promise<Read<T>> {
  const op = OPERATIONS.find((o) => o.name === name);
  const check = VALIDATORS[name];
  if (op === undefined || op.base === "page" || check === undefined) {
    return { ok: false, failure: { kind: "unavailable" } };
  }
  const box: { value: T | null } = { value: null };
  let o: ApiOutcome;
  try {
    o = await api().call(op, {}, undefined, (v) => {
      box.value = check(v) ? decode(v) : null;
      return box.value !== null;
    });
  } catch {
    return { ok: false, failure: { kind: "failed", reason: "network" } };
  }
  return o.kind === "done" && box.value !== null ? { ok: true, value: box.value } : { ok: false, failure: failureOf(o) };
}

/** The caller's mailbox. It never throws. */
export function readMyMailbox(): Promise<Read<Mailbox>> {
  return read("me.mailbox", readMailbox);
}

let counted: Promise<number | null> | null = null;

/** The number of messages to act on, read once per page load, or null. */
export function mailboxCount(): Promise<number | null> {
  counted ??= readMyMailbox()
    .then((r) => (r.ok ? r.value.open : null))
    .catch(() => null);
  return counted;
}

/** A day of a message, such as its since or due day, in words with `key` around it, or null. */
function dayWords(micros: string | null, key: string): HTMLElement | null {
  const day = calendarDay(dayOf(micros));
  if (day === null) {
    return null;
  }
  const time = dayTime(day);
  time.textContent = mailboxLabel(key, { day: time.textContent ?? day.text });
  return time;
}

/**
 * One message as a row: its link, its days in words under it, and for a
 * notice its read mark on the right and, while unread, a button to
 * mark it read (MB-Q1, ADR-020).
 */
function item(m: MailMessage, reload: () => void, fail: () => void, names: ReadonlyMap<string, string>): ResourceItemProps {
  const meta: Child[] = [];
  for (const d of [dayWords(m.since, "mailbox.since"), dayWords(m.due, "mailbox.due")]) {
    if (d === null) {
      continue;
    }
    if (meta.length > 0) {
      meta.push(" · ");
    }
    meta.push(d);
  }
  const title = mailboxLabel(messageKey(m), labelArgs(m, MAILBOX_LABELS[messageKey(m)] ?? "", names, mailboxLabel("mailbox.programme.unnamed")));
  const actions: HTMLElement[] = [];
  if (m.read === false) {
    const b = button({
      kind: "action",
      variant: "secondary",
      size: "small",
      label: mailboxLabel("mailbox.mark_read"),
      data: { "data-mark-read": m.id },
      onPress: async () => {
        const o = await command("me.mailbox.mark_read", [], { message: m.id }, anyObject);
        if (o.kind === "done") {
          reload();
        } else {
          fail();
        }
      },
      onFailure: fail,
    });
    actions.push(b);
  }
  return {
    title,
    href: m.href,
    meta,
    data: { "data-mail": m.id, "data-kind": m.kind },
    ...(m.read === null
      ? {}
      : { badge: { tone: m.read ? "neutral" : "info", text: mailboxLabel(m.read ? "mailbox.read" : "mailbox.unread"), data: { "data-read": String(m.read) } } }),
    actions,
  };
}

/** Mounts the mailbox page. */
export function mountMailbox(): void {
  const f = frame(mailboxLabel("mailbox.title"));
  f.main.append(h("p", { class: "muted" }, [mailboxLabel("mailbox.intro")]));
  const body = h("div", { id: "mailbox-body" }, []);
  f.main.append(body);
  const fail = (): void => {
    f.alerts.show([mailboxLabel("mailbox.mark_failed")]);
  };
  const render = (): void => {
    run(f, async () => {
      const r = await readMyMailbox();
      if (!r.ok) {
        showFailure(f, r.failure);
        return;
      }
      const names = await programmeNames();
      const { work, notices } = split(r.value);
      const open = r.value.open;
      const unread = notices.filter((m) => m.read === false).length;
      const rows = (m: MailMessage): ResourceItemProps => item(m, render, fail, names);
      const noWork: EmptyStateOptions = { icon: "inbox", title: mailboxLabel("mailbox.empty_title"), text: mailboxLabel("mailbox.empty"), attrs: { id: "mailbox-empty" } };
      const noNotices: EmptyStateOptions = { icon: "bell", title: mailboxLabel("mailbox.no_notices_title"), text: mailboxLabel("mailbox.no_notices") };
      body.replaceChildren(
        h("section", { id: "mailbox-work", "aria-labelledby": "mailbox-work-title" }, [
          h("h2", { id: "mailbox-work-title" }, [
            mailboxLabel("mailbox.work"),
            countBadge({ count: open, label: mailboxLabel("mailbox.open_count", { count: String(open) }), data: { "data-open": String(open) } }),
          ]),
          // The empty state keeps its own id rather than the list's.
          work.length === 0 ? emptyState(noWork) : resourceList({ id: "mailbox-list", label: mailboxLabel("mailbox.work"), items: work, item: rows, empty: noWork }),
        ]),
        h("section", { id: "mailbox-notices", "aria-labelledby": "mailbox-notices-title" }, [
          h("h2", { id: "mailbox-notices-title" }, [
            mailboxLabel("mailbox.notices"),
            countBadge({ count: unread, label: mailboxLabel("mailbox.unread_count", { count: String(unread) }), data: { "data-unread": String(unread) } }),
          ]),
          notices.length === 0 ? emptyState(noNotices) : resourceList({ id: "mailbox-notice-list", label: mailboxLabel("mailbox.notices"), items: notices, item: rows, empty: noNotices }),
        ]),
      );
    });
  };
  render();
}

// ---------------------------------------------------------------------------
// The prepared action page
// ---------------------------------------------------------------------------

/** One pending action as `pending.list` gives it, to its own account. */
export interface PendingAction {
  readonly id: string;
  readonly op: string;
  readonly request: string;
  readonly digest: string;
  readonly expires: string;
  readonly status: "open" | "confirmed" | "expired" | "discarded";
}

const STATUSES = ["open", "confirmed", "expired", "discarded"] as const;

/** The `pending.list` reply, or null when it does not fit. */
export function readPendingList(v: unknown): readonly PendingAction[] | null {
  if (!Array.isArray(v)) {
    return null;
  }
  const out: PendingAction[] = [];
  for (const x of v as readonly unknown[]) {
    if (typeof x !== "object" || x === null || Array.isArray(x)) {
      return null;
    }
    const o = x as Readonly<Record<string, unknown>>;
    const { id, op, request, digest, expires, status } = o;
    if (
      typeof id !== "string" ||
      typeof op !== "string" ||
      typeof request !== "string" ||
      typeof digest !== "string" ||
      !/^[0-9a-f]{64}$/.test(digest) ||
      typeof expires !== "string" ||
      typeof status !== "string" ||
      !(STATUSES as readonly string[]).includes(status)
    ) {
      return null;
    }
    out.push(Object.freeze({ id, op, request, digest, expires, status: status as PendingAction["status"] }));
  }
  return Object.freeze(out);
}

function back(): HTMLElement {
  return h("p", {}, [h("a", { href: MAILBOX_PATHS.mailbox, "data-mail-back": "" }, [mailboxLabel("pending.back")])]);
}

function say(f: Frame, key: string): void {
  f.alerts.show([mailboxLabel(key)]);
}

/** Mounts the page of pending action `id`. */
export function mountPendingAction(id: string): void {
  const f = frame(mailboxLabel("pending.title"));
  f.main.append(h("p", { class: "muted" }, [mailboxLabel("pending.intro")]));
  run(f, async () => {
    const r = await read("pending.list", readPendingList);
    if (!r.ok) {
      showFailure(f, r.failure);
      return;
    }
    const a = r.value.find((x) => x.id === id);
    if (a === undefined) {
      say(f, "pending.not_found");
      f.main.append(back());
      return;
    }
    const status = h("p", { id: "pending-status", role: "status", "data-status": a.status }, [a.status]);
    // TW-9: the request is untrusted text, shown as text only.
    const request = h("pre", { id: "pending-request", class: "pending-request" }, [a.request]);
    const details = h("dl", { class: "pending-details" }, [
      h("dt", {}, [mailboxLabel("pending.op")]),
      h("dd", { id: "pending-op" }, [a.op]),
      h("dt", {}, [mailboxLabel("pending.expires")]),
      h("dd", {}, [((d) => (d === null ? a.expires : (formatDay(d) ?? d)))(dayOf(a.expires))]),
      h("dt", {}, [mailboxLabel("pending.status")]),
      h("dd", {}, [status]),
    ]);
    f.main.append(details, h("h2", {}, [mailboxLabel("pending.request")]), request);
    if (a.status !== "open") {
      say(f, "pending.closed");
      f.main.append(back());
      return;
    }
    const confirm = h("button", { type: "button", class: "btn btn--primary", "data-pending": "confirm" }, [mailboxLabel("pending.confirm")]);
    const discard = h("button", { type: "button", class: "btn", "data-pending": "discard" }, [mailboxLabel("pending.discard")]);
    const finish = (key: string, next: string): void => {
      confirm.remove();
      discard.remove();
      status.textContent = next;
      status.setAttribute("data-status", next);
      say(f, key);
    };
    confirm.addEventListener("click", () => {
      void command("pending.confirm", [a.id], { shown: a.digest }, anyObject).then((o) => {
        if (o.kind === "done") {
          finish("pending.done", "confirmed");
        } else {
          say(f, "pending.failed");
        }
      });
    });
    discard.addEventListener("click", () => {
      void command("pending.discard", [a.id], {}, anyObject).then((o) => {
        if (o.kind === "done") {
          finish("pending.discarded", "discarded");
        } else {
          say(f, "pending.failed");
        }
      });
    });
    f.main.append(h("p", { class: "btn-row" }, [confirm, " ", discard]), back());
  });
}
