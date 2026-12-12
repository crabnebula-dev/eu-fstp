// The import review, `/app/programmes/{p}/creator/imports` (I-65; M4
// design sections 2.2 J1 and 3.3).
//
// Every value a document import proposes is shown with its evidence, as
// text only. It takes effect only when a named programme manager
// confirms or edits it, one proposal at a time. There is no bulk action
// (Q30, interim). A proposal that conflicts with the funder profile is
// flagged, never adjusted, and confirming it needs an explicit
// acknowledgement. A proposed P-05 while the draft holds no P-58 is
// flagged too: no ceiling exists to check it against (I-50, L-10), and
// the page compares no amounts itself (ADR-014 "Money"). The document is untrusted data: nothing from it is
// parsed as markup or followed as a link.

import { h } from "../../core/dom.js";
import { labelWithHelp } from "../../help/help.js";
import { clearProblems, fieldEditor, fieldLabel, firstControl, showProblems } from "../editor.js";
import { fieldOf } from "../fields.js";
import { frame, hush, ready, warn } from "../frame.js";
import { t } from "../i18n.js";
import { canonicalJson, draftValue, proposalOrder, readProposals, type ProposalRow } from "../model.js";
import { anyObject, call, report } from "../ops.js";
import { PATHS, failed, link, loadDraft, queue } from "./common.js";
import { button, buttonGroup } from "../../ui/button.js";
import { emptyItem, statusRegion } from "../../ui/feedback.js";
import { inputEl } from "../../ui/form.js";

/** Mounts the import review of programme `p`. */
export function mount(p: string): void {
  const { main, alert } = frame({ title: t.label("creator.imports.title"), alertId: "creator-error" });
  const list = h("ul", { id: "proposals", "aria-labelledby": "proposals-title" });
  const write = queue();

  /** Sends one resolution against the current revision. */
  const sending = new Set<string>();
  const resolve = (row: ProposalRow, resolution: Readonly<Record<string, unknown>>, acknowledged: boolean): Promise<boolean> => {
    // One resolution per proposal: a second press while one is sent does nothing.
    if (sending.has(row.id)) return Promise.resolve(false);
    sending.add(row.id);
    return new Promise<boolean>((done) => {
      void write(async () => {
        hush(alert);
        const d = await loadDraft(p, alert);
        if (d === null) {
          done(false);
          return;
        }
        const o = await call(
          "import.resolve",
          [p, row.id],
          { base: d.revision, conflict_acknowledged: acknowledged, resolution, shown: row.digest },
          anyObject,
        );
        done(!report(alert, o));
      });
    }).finally(() => {
      sending.delete(row.id);
    });
  };

  /**
   * Why a proposal is flagged: the server found a conflict with the
   * funder profile, or it proposes P-05 while no P-58 is saved.
   */
  type Flag = "profile" | "unset" | null;

  const item = (row: ProposalRow, flag: Flag): HTMLElement => {
    const def = fieldOf(row.field);
    const shown = typeof row.value === "string" ? row.value : (canonicalJson(row.value) ?? "");
    const li = h("li", { "data-proposal": row.id, "data-field": row.field, "data-flagged": flag !== null ? "true" : "false" }, [
      h("h3", {}, [fieldLabel(row.field)]),
      h("p", {}, [
        t.label("creator.imports.proposed"),
        " ",
        h("code", { "data-role": "value", "data-json": canonicalJson(row.value) ?? "null" }, [shown]),
      ]),
      h("blockquote", { "data-role": "evidence" }, row.evidence.length === 0 ? [t.label("creator.imports.no_evidence")] : row.evidence.map((e) => h("p", {}, [e.text]))),
    ]);
    const state = statusRegion();
    const done = (resolution: "confirmed" | "edited" | "dismissed"): void => {
      li.setAttribute("data-resolution", resolution);
      actions.replaceChildren();
      editBox.replaceChildren();
      state.textContent =
        resolution === "confirmed"
          ? t.label("creator.imports.confirmed")
          : resolution === "edited"
            ? t.label("creator.imports.edited")
            : t.label("creator.imports.dismissed");
    };
    const actions = buttonGroup({ buttons: [] });
    const editBox = h("div", { class: "fstp-edit" });
    if (row.resolution !== null) {
      li.append(state);
      done(row.resolution);
      return li;
    }
    // The acknowledgement keeps its own label, which carries the field help.
    let ack: HTMLInputElement | null = null;
    if (flag !== null) {
      const id = `ack.${row.id}`;
      ack = inputEl({ id, type: "checkbox", "data-role": "conflict-ack" });
      li.append(
        h("p", { class: "fstp-note" }, [t.label(flag === "unset" ? "creator.imports.flagged_unset" : "creator.imports.flagged")]),
        h("div", { class: "fstp-check" }, [ack, ...labelWithHelp(id, t.label("creator.imports.conflict_ack"), "help.import.conflict_ack")]),
      );
    }
    const acknowledged = (): boolean => ack?.checked === true;
    const needsAck = (): boolean => {
      if (flag !== null && !acknowledged()) {
        warn(alert, t.label("creator.imports.ack_needed"));
        if (ack !== null) ack.focus();
        return true;
      }
      return false;
    };
    const onFailure = failed(alert);
    const confirm = button({
      kind: "action",
      data: { "data-action": "confirm" },
      label: t.label("creator.imports.confirm"),
      variant: "secondary",
      onFailure,
      onPress: async () => {
        if (needsAck()) return;
        if (await resolve(row, { kind: "confirm", value: row.value }, acknowledged())) done("confirmed");
      },
    });
    const edit = button({ kind: "plain", data: { "data-action": "edit" }, label: t.label("creator.imports.edit"), variant: "secondary" });
    edit.setAttribute("aria-expanded", "false");
    const dismiss = button({
      kind: "action",
      data: { "data-action": "dismiss" },
      label: t.label("creator.imports.dismiss"),
      variant: "secondary",
      onFailure,
      onPress: async () => {
        if (await resolve(row, { kind: "dismiss" }, acknowledged())) done("dismissed");
      },
    });
    edit.addEventListener("click", () => {
      if (def === null || editBox.childElementCount > 0) return;
      const editor = fieldEditor(def, row.value, { mark: false, prefix: `q.${row.id}` });
      const save = button({
        kind: "action",
        data: { "data-action": "save-edit" },
        label: t.label("creator.imports.save_edit"),
        variant: "secondary",
        onFailure,
        onPress: async () => {
          clearProblems(editBox);
          const r = editor.read();
          if (!r.ok) {
            warn(alert, t.label("creator.step.problems"));
            showProblems(r.problems);
            return;
          }
          if (canonicalJson(r.value) === canonicalJson(row.value)) {
            warn(alert, t.label("creator.imports.edit_same"));
            return;
          }
          if (needsAck()) return;
          if (await resolve(row, { kind: "edit", value: r.value }, acknowledged())) done("edited");
        },
      });
      editBox.replaceChildren(editor.root, save);
      edit.setAttribute("aria-expanded", "true");
      firstControl(editor.root)?.focus();
    });
    // Daniel, 2026-11-15: removing the document drops its open values. It
    // is a draft record, so it voids the report (I-66).
    const removal = button({
      kind: "action",
      data: { "data-action": "remove-document" },
      label: t.label("creator.imports.remove"),
      variant: "secondary",
      onFailure,
      onPress: async () => {
        if (!(await removeDocument(row.document))) return;
        for (const other of Array.from(list.querySelectorAll(`[data-document="${row.document}"]`))) {
          other.remove();
        }
        list.append(h("li", { role: "status" }, [t.label("creator.imports.removed")]));
      },
    });
    li.setAttribute("data-document", row.document);
    actions.append(confirm, edit, dismiss, removal);
    li.append(actions, editBox, state);
    return li;
  };

  /** Removes one imported document against the current revision. */
  const removeDocument = (doc: string): Promise<boolean> =>
    new Promise<boolean>((done) => {
      void write(async () => {
        hush(alert);
        const d = await loadDraft(p, alert);
        if (d === null) {
          done(false);
          return;
        }
        const o = await call("import.remove", [p, doc], { base: d.revision }, anyObject);
        done(!report(alert, o));
      });
    });

  main.append(
    h("p", {}, [t.label("creator.imports.intro")]),
    h("h2", { id: "proposals-title" }, [t.label("creator.imports.proposals")]),
    list,
    h("p", {}, [link(PATHS.step(p, "funder"), t.label("creator.imports.to_steps"))]),
  );

  void (async () => {
    const o = await call("import.list", [p], undefined, (v) => readProposals(v) !== null);
    if (report(alert, o) || o.kind !== "done") return;
    const rows = proposalOrder(readProposals(o.body) ?? []);
    const d = await loadDraft(p, alert);
    if (d === null) return;
    const ceilingUnset = draftValue(d, "funder.p58_recipient_ceiling") === null;
    const flagOf = (row: ProposalRow): Flag =>
      row.flagged ? "profile" : row.field === "money.p05_recipient_cap" && ceilingUnset ? "unset" : null;
    list.replaceChildren(...rows.map((r) => item(r, flagOf(r))));
    if (rows.length === 0) {
      list.append(emptyItem({ title: t.label("creator.imports.none_title"), text: t.label("creator.imports.none") }));
    }
    ready(main);
  })();
}
