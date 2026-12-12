// The tenant admin's funder profiles page, `/app/admin/funder-profiles`
// (Daniel, 2026-11-15 late: "A tenant may copy one into a tenant-owned
// profile and edit it. A programme pins one, as today.").
//
// - It reads `tenant.funder_profiles`. The page gate admits a tenant admin
//   only, by the same read (SA-09, `fstp_access::PAGES`).
// - A copy and a save are high-risk, so the cell asks for a step-up, and a
//   cancelled step-up changes nothing. Each save records a new version.

import { helpToggle } from "../../ui/help.js";
import { h, type Child } from "../../core/dom.js";
import type { I18n } from "../../core/i18n.js";
import type { RouteDef } from "../../core/router.js";
import { act, anyObject, link } from "../../grant/kit.js";
import { frame, pageI18n, readOp, type Frame, type JudgingPage, type PageEnv } from "../../reviewer/kit.js";
import { ADMIN_PROFILE_LABELS } from "./messages.en.js";
import { copyBody, decodeProfiles, latestTenant, saveBody, type ProfileRow } from "./model.js";
import { badge, emptyState } from "../../ui/feedback.js";
import { dataTable } from "../../ui/list.js";
import { button } from "../../ui/button.js";
import { formEl, onSubmit, textArea, textField, selectField } from "../../ui/form.js";
import { card } from "../../ui/layout.js";

/** The path of the page. */
export const ADMIN_PROFILE_PATHS = Object.freeze({
  profiles: "/app/admin/funder-profiles",
  home: "/app/",
});

function labels(env: PageEnv): I18n {
  return pageI18n(env, ADMIN_PROFILE_LABELS);
}

const isReply = (v: unknown): v is readonly ProfileRow[] => decodeProfiles(v) !== null;

function table(t: I18n, rows: readonly ProfileRow[]): HTMLElement {
  return dataTable<ProfileRow>({
    id: "profiles-table",
    caption: t.label("admin.profiles.list.caption"),
    primary: { header: t.label("admin.profiles.col.id"), cell: (r) => ({ title: r.id }) },
    columns: [
      { header: t.label("admin.profiles.col.version"), cell: (r) => [r.version] },
      {
        header: t.label("admin.profiles.col.owner"),
        kind: "badges",
        cell: (r) => [badge({ tone: r.owner === "tenant" ? "info" : "neutral", text: t.label(`admin.profiles.owner.${r.owner}`) })],
      },
      { header: t.label("admin.profiles.col.source"), cell: (r) => [r.source === null ? t.label("admin.profiles.source.none") : t.label("admin.profiles.source.row", r.source)] },
    ],
    rows,
    rowHooks: (r) => ({ data: { "data-profile": r.id, "data-version": r.version, "data-owner": r.owner } }),
    missing: t.label("admin.profiles.missing"),
    empty: { icon: "file-text", title: t.label("admin.profiles.list.none_title"), text: t.label("admin.profiles.list.none") },
  });
}

function copyForm(env: PageEnv, t: I18n, f: Frame, rows: readonly ProfileRow[], reload: () => Promise<void>): HTMLElement {
  const from = selectField({
    id: "profile-copy-from",
    label: t.label("admin.profiles.copy.from"),
    options: rows.map((r, i) => h("option", { value: String(i) }, [`${r.id} ${r.version}`])),
  });
  const id = textField({ id: "profile-copy-id", label: t.label("admin.profiles.copy.id"), autocomplete: "off" });
  const submit = button({ kind: "submit", id: "profile-copy-submit", label: t.label("admin.profiles.copy.submit"), variant: "primary" });
  submit.disabled = rows.length === 0;
  const form = formEl("profile-copy-form", [
    from.root,
    id.root,
    submit,
  ]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const source = rows[Number(from.control.value)];
    const body = source === undefined ? null : copyBody(id.control.value.trim(), source);
    if (body === null) {
      f.alert(t.label("admin.profiles.copy.invalid"));
      return;
    }
    const done = await act(env, "tenant.funder_profile.copy", {}, body, anyObject);
    if (!done.ok) {
      f.problem(done.problem);
      return;
    }
    await reload();
    f.status(t.label("admin.profiles.copy.done", { id: body["id"] ?? "" }));
  }, f.failed);
  return form;
}

function editForm(env: PageEnv, t: I18n, f: Frame, rows: readonly ProfileRow[], reload: () => Promise<void>): Child[] {
  const mine = latestTenant(rows);
  if (mine.length === 0) {
    return [emptyState({ icon: "file-text", title: t.label("admin.profiles.edit.none_title"), text: t.label("admin.profiles.edit.none"), attrs: { id: "profile-edit-none" } })];
  }
  const which = selectField({
    id: "profile-edit-which",
    label: t.label("admin.profiles.edit.which"),
    options: mine.map((r, i) => h("option", { value: String(i) }, [`${r.id} ${r.version}`])),
  });
  const text = textArea({ id: "profile-edit-text", label: t.label("admin.profiles.edit.text"), rows: 16, value: mine[0]?.text ?? "" });
  which.control.addEventListener("change", () => {
    text.control.value = mine[Number(which.control.value)]?.text ?? "";
  });
  const submit = button({ kind: "submit", id: "profile-edit-submit", label: t.label("admin.profiles.edit.submit"), variant: "primary" });
  const form = formEl("profile-edit-form", [
    which.root,
    text.root,
    submit,
  ]);
  onSubmit(form, submit, async () => {
    f.clearAlert();
    const target = mine[Number(which.control.value)];
    const body = target === undefined ? null : saveBody(target.id, text.control.value);
    if (body === null || target === undefined) {
      f.alert(t.label("admin.profiles.edit.invalid"));
      return;
    }
    const done = await act(env, "tenant.funder_profile.save", {}, body, anyObject);
    if (!done.ok) {
      f.problem(done.problem);
      return;
    }
    await reload();
    f.status(t.label("admin.profiles.edit.done", { id: target.id }));
  }, f.failed);
  return [form];
}

async function mountProfiles(env: PageEnv): Promise<void> {
  const t = labels(env);
  const f: Frame = frame(env, t, t.label("admin.profiles.title"));
  const load = async (): Promise<void> => {
    const r = await readOp(env, "tenant.funder_profiles", {}, isReply);
    const rows = r.ok ? decodeProfiles(r.data) : null;
    if (!r.ok || rows === null) {
      if (!r.ok) f.problem(r.problem);
      f.show([h("p", {}, [link(ADMIN_PROFILE_PATHS.home, t.label("admin.profiles.back"))])]);
      return;
    }
    const help = helpToggle("profile-version", t.label("admin.profiles.version_term"), t.label("admin.profiles.version_help"));
    f.show([
      h("p", {}, [t.label("admin.profiles.intro")]),
      h("p", {}, [t.label("admin.profiles.version_term"), " ", help.button]), help.region,
      card({ id: "profiles-list", titleId: "profiles-list-heading", title: t.label("admin.profiles.list.heading"), body: [table(t, rows)] }),
      card({ id: "profiles-copy", titleId: "profiles-copy-heading", title: t.label("admin.profiles.copy.heading"), body: [copyForm(env, t, f, rows, load)] }),
      card({ id: "profiles-edit", titleId: "profiles-edit-heading", title: t.label("admin.profiles.edit.heading"), body: editForm(env, t, f, rows, load) }),
    ]);
  };
  await load();
}

const route = (name: string, pattern: string): RouteDef => ({ name, pattern, segments: {} });

/** The funder profiles page. */
export const ADMIN_PROFILE_PAGES: readonly JudgingPage[] = [
  { route: route("admin.funder_profiles", ADMIN_PROFILE_PATHS.profiles), mount: (env) => mountProfiles(env) },
];

/** Mounts the funder profiles page for `path`. False, and nothing rendered, for any other path. */
export async function mountAdminProfiles(env: PageEnv, path: string): Promise<boolean> {
  const p = path.endsWith("/") && path.length > 1 ? path.slice(0, -1) : path;
  const page = ADMIN_PROFILE_PAGES.find((x) => x.route.pattern === p);
  if (page === undefined) {
    return false;
  }
  await page.mount(env, {});
  return true;
}
