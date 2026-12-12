// The tenant admin's erasure page, `/app/admin/erasures` (P-41, ADR-007;
// Daniel, 2026-11-15 late, `docs/handoff/m3-exit-audit.md` section 9;
// lane m5/retention).
//
// - It reads `admin.erasures`: the grants whose funder retention ended
//   and the erasure log. The page gate admits a tenant admin only, by the
//   same read (SA-09, `fstp_access::PAGES`).
// - A tenant admin requests the erasure of one grant's texts with its
//   cause through `admin.request_erasure`. The request is high-risk, so
//   the cell asks for a step-up, and a cancelled step-up changes nothing.
//   The cell refuses a grant whose retention has not ended (P-41).
// - The mailbox notice `admin.retention_ended` links here. The tenant
//   admin's home and navigation link here too.
//
// - Lane L39 (ADR-007, Daniel 2026-11-23, decision 1c): each import
//   document has an "Erase" row action, which opens a reason form under
//   the table, through `admin.erase_document`. No step-up: no invariant
//   asks for one. Each log row says whether the system or an account
//   authorised it, never which account (R-CF-03), and shows the stated
//   reason.
//
// Ids, causes and dates only (I-27), and the reason a tenant admin stated:
// no other text, no name, no account.

import { h, type Child } from "../../core/dom.js";
import { programmeNames } from "../../home/titles.js";
import type { I18n } from "../../core/i18n.js";
import type { RouteDef } from "../../core/router.js";
import { act, anyObject, link } from "../../grant/kit.js";
import { frame, pageI18n, readOp, type Frame, type JudgingPage, type PageEnv } from "../../reviewer/kit.js";
import { ADMIN_ERASURE_LABELS } from "./messages.en.js";
import { ERASURE_CAUSES, MAX_REASON, dayOf, decodeErasures, eraseBody, requestBody, type DocumentRow, type ErasuresReply } from "./model.js";
import { badge, emptyState } from "../../ui/feedback.js";
import { dataTable } from "../../ui/list.js";
import type { MenuAction } from "../../ui/menu.js";
import { button } from "../../ui/button.js";
import { formEl, inlineField, onSubmit, selectField, textField } from "../../ui/form.js";
import { card } from "../../ui/layout.js";

/** The path of the page. */
export const ADMIN_ERASURE_PATHS = Object.freeze({
  erasures: "/app/admin/erasures",
  home: "/app/",
});

function labels(env: PageEnv): I18n {
  return pageI18n(env, ADMIN_ERASURE_LABELS);
}

const isReply = (v: unknown): v is ErasuresReply => decodeErasures(v) !== null;

/** The grants whose retention ended, one line each. */
function endedList(t: I18n, r: ErasuresReply, nameOf: (p: string) => string): Child[] {
  if (r.retentionEnded.length === 0) {
    return [emptyState({ icon: "eraser", title: t.label("admin.erasures.ended.none_title"), text: t.label("admin.erasures.ended.none"), attrs: { id: "erasures-ended-none" } })];
  }
  return [
    h(
      "ul",
      { id: "erasures-ended" },
      r.retentionEnded.map((e) =>
        h("li", { "data-grant": e.grant }, [
          t.label("admin.erasures.ended.row", {
            grant: e.grant,
            name: nameOf(e.programme),
            start: dayOf(e.start),
            end: dayOf(e.end),
          }),
        ]),
      ),
    ),
  ];
}

/** The erasure log, one line per erased text. */
function logList(t: I18n, r: ErasuresReply): Child[] {
  if (r.erasures.length === 0) {
    return [emptyState({ title: t.label("admin.erasures.log.none_title"), text: t.label("admin.erasures.log.none"), attrs: { id: "erasures-log-none" } })];
  }
  return [
    h(
      "ul",
      { id: "erasures-log" },
      r.erasures.map((e) =>
        h("li", { "data-text": e.text, "data-cause": e.cause, "data-kind": e.kind }, [
          t.label("admin.erasures.log.row", {
            text: e.text,
            kind: t.label(`admin.erasures.kind.${e.kind}`),
            grant: e.grant ?? t.label("admin.erasures.log.no_grant"),
            cause: t.label(`admin.erasures.cause.${e.cause}`),
            requested: dayOf(e.requestedAt),
            completed: e.completedAt === null ? t.label("admin.erasures.log.pending") : dayOf(e.completedAt),
          }),
          ...(e.destroyedEpoch === null ? [] : [" ", t.label("admin.erasures.log.epoch", { epoch: e.destroyedEpoch })]),
          " ",
          t.label(`admin.erasures.authoriser.${e.authoriser}`),
          ...(e.reason === null ? [] : [" ", t.label("admin.erasures.log.reason", { reason: e.reason })]),
        ]),
      ),
    ),
  ];
}

/**
 * The erase form of one import document: its reason and the "Erase"
 * button on one row. It stays hidden under the table until the row's
 * "Erase" action opens it, since a reason does not fit a row cell.
 */
function eraseForm(env: PageEnv, t: I18n, f: Frame, d: DocumentRow, reload: () => Promise<void>): { readonly form: HTMLFormElement; readonly reason: HTMLInputElement } {
  const id = `erase-reason-${d.document}`;
  const reason = textField({ id, label: t.label("admin.erasures.documents.reason"), maxLength: MAX_REASON, required: true });
  const submit = button({ kind: "submit", id: `erase-submit-${d.document}`, label: t.label("admin.erasures.documents.erase"), variant: "danger" });
  const titleId = `erase-title-${d.document}`;
  const form = formEl(`erase-form-${d.document}`, [
    h("h3", { id: titleId }, [t.label("admin.erasures.documents.form_title", { document: d.document })]),
    inlineField(reason, submit),
  ]);
  form.setAttribute("aria-labelledby", titleId);
  form.hidden = true;
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const body = eraseBody(reason.control.value);
    if (body === null) {
      f.alert(t.label("admin.erasures.documents.invalid", { max: String(MAX_REASON) }));
      return;
    }
    const done = await act(env, "admin.erase_document", { document: d.document }, body, anyObject);
    if (!done.ok) {
      f.problem(done.problem);
      return;
    }
    await reload();
    f.status(t.label("admin.erasures.documents.done", { document: d.document }));
  }, f.failed);
  return { form, reason: reason.control };
}

/** The import documents a tenant admin may erase, then the erase forms their rows open (lane L39). */
function documentList(env: PageEnv, t: I18n, f: Frame, r: ErasuresReply, reload: () => Promise<void>, nameOf: (p: string) => string): Child[] {
  const forms: HTMLElement[] = [];
  const table = dataTable<DocumentRow>({
    id: "erasures-documents",
    caption: t.label("admin.erasures.documents.caption"),
    primary: {
      header: t.label("admin.erasures.documents.col.document"),
      cell: (d) => ({ title: t.label("admin.erasures.documents.title", { document: d.document }), detail: nameOf(d.programme) }),
    },
    columns: [
      { header: t.label("admin.erasures.documents.col.media"), cell: (d) => [d.media] },
      {
        header: t.label("admin.erasures.documents.col.status"),
        kind: "badges",
        cell: (d) => [
          d.erased
            ? badge({ tone: "neutral", text: t.label("admin.erasures.documents.erased") })
            : badge({ tone: "info", text: t.label("admin.erasures.documents.kept") }),
        ],
      },
    ],
    rows: r.documents,
    rowHooks: (d) => ({ data: { "data-document": d.document } }),
    actions: {
      header: t.label("admin.erasures.documents.col.actions"),
      menuLabel: t.label("admin.erasures.documents.col.actions"),
      menuName: (d) => t.label("admin.erasures.documents.menu_name", { document: d.document }),
      of: (d): MenuAction[] => {
        if (d.erased) return [];
        const { form, reason } = eraseForm(env, t, f, d, reload);
        forms.push(form);
        return [
          {
            id: `erase-open-${d.document}`,
            data: { "data-action": "erase" },
            label: t.label("admin.erasures.documents.erase"),
            danger: true,
            onPress: () => {
              form.hidden = false;
              reason.focus();
            },
          },
        ];
      },
      onFailure: f.failed,
    },
    missing: t.label("admin.erasures.missing"),
    empty: { icon: "file-text", title: t.label("admin.erasures.documents.none_title"), text: t.label("admin.erasures.documents.none") },
  });
  return [table, ...forms];
}

/** The request form: a grant whose retention ended, and a cause. */
function requestForm(env: PageEnv, t: I18n, f: Frame, r: ErasuresReply, reload: () => Promise<void>): HTMLElement {
  const grant = selectField({
    id: "erasure-grant",
    label: t.label("admin.erasures.request.grant"),
    options: r.retentionEnded.map((e) => h("option", { value: e.grant }, [e.grant])),
  });
  const cause = selectField({
    id: "erasure-cause",
    label: t.label("admin.erasures.request.cause"),
    options: ERASURE_CAUSES.map((c) => h("option", { value: c }, [t.label(`admin.erasures.cause.${c}`)])),
  });
  const submit = button({ kind: "submit", id: "erasure-submit", label: t.label("admin.erasures.request.submit"), variant: "primary" });
  submit.className = "fstp-primary";
  submit.disabled = r.retentionEnded.length === 0;
  const form = formEl("erasure-form", [
    grant.root,
    cause.root,
    submit,
  ]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const body = requestBody(cause.control.value, grant.control.value);
    if (body === null) {
      f.alert(t.label("admin.erasures.request.invalid"));
      return;
    }
    const done = await act(env, "admin.request_erasure", {}, body, anyObject);
    if (!done.ok) {
      f.problem(done.problem);
      return;
    }
    await reload();
    f.status(t.label("admin.erasures.request.done", { grant: body.grant }));
  }, f.failed);
  return form;
}

async function mountErasures(env: PageEnv): Promise<void> {
  const t = labels(env);
  const f: Frame = frame(env, t, t.label("admin.erasures.title"));
  const load = async (): Promise<void> => {
    const r = await readOp(env, "admin.erasures", {}, isReply);
    if (!r.ok) {
      f.problem(r.problem);
      f.show([h("p", {}, [link(ADMIN_ERASURE_PATHS.home, t.label("admin.erasures.back"))])]);
      return;
    }
    const data = decodeErasures(r.data);
    if (data === null) {
      f.problem({ kind: "failed", reason: "invalid_response" });
      return;
    }
    // R-NF-04: each programme by its saved name, never by its number.
    const names = await programmeNames();
    const nameOf = (p: string): string => names.get(p) ?? t.label("admin.erasures.programme.unnamed");
    f.show([
      h("p", {}, [t.label("admin.erasures.intro")]),
      card({ id: "erasures-retention", titleId: "erasures-retention-heading", title: t.label("admin.erasures.ended.heading"), body: [
        h("p", {}, [t.label("admin.erasures.ended.intro")]),
        ...endedList(t, data, nameOf),
      ] }),
      card({ id: "erasures-request", titleId: "erasures-request-heading", title: t.label("admin.erasures.request.heading"), body: [
        h("p", {}, [t.label("admin.erasures.request.intro")]),
        requestForm(env, t, f, data, load),
      ] }),
      card({ id: "erasures-documents-section", titleId: "erasures-documents-section-heading", title: t.label("admin.erasures.documents.heading"), body: [
        h("p", {}, [t.label("admin.erasures.documents.intro")]),
        ...documentList(env, t, f, data, load, nameOf),
      ] }),
      card({ id: "erasures-log-section", titleId: "erasures-log-section-heading", title: t.label("admin.erasures.log.heading"), body: logList(t, data) }),
      h("p", {}, [link(ADMIN_ERASURE_PATHS.home, t.label("admin.erasures.back"))]),
    ]);
  };
  await load();
}

const route = (name: string, pattern: string): RouteDef => ({ name, pattern, segments: {} });

/** The erasure page. */
export const ADMIN_ERASURE_PAGES: readonly JudgingPage[] = [
  { route: route("admin.erasures", ADMIN_ERASURE_PATHS.erasures), mount: (env) => mountErasures(env) },
];

/** Mounts the erasure page for `path`. False, and nothing rendered, for any other path. */
export async function mountAdminErasures(env: PageEnv, path: string): Promise<boolean> {
  const p = path.endsWith("/") && path.length > 1 ? path.slice(0, -1) : path;
  const page = ADMIN_ERASURE_PAGES.find((x) => x.route.pattern === p);
  if (page === undefined) {
    return false;
  }
  await page.mount(env, {});
  return true;
}
