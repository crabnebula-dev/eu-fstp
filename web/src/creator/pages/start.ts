// Opening a draft and choosing its starting point (R-PG-02, R-LG-03; M4
// design sections 2.2 J1 and 3.2).
//
// - `/app/creator/new`: `#creator-open` opens a draft with the default
//   funder profile, `creator.open_draft`. It creates a programme, so it
//   is high-risk: the server asks for a step-up, and a cancelled step-up
//   creates nothing (Q10).
// - `/app/programmes/{p}/creator/start`: blank, clone, a template, or a
//   document import (`creator.apply_start`, `import.upload`). A template
//   start leaves template narrative for a person to accept (TH-49).

import { h } from "../../core/dom.js";
import { labelWithHelp } from "../../help/help.js";
import { button } from "../../ui/button.js";
import { inputEl, selectEl } from "../../ui/form.js";
import { frame, go, hush, ready, warn } from "../frame.js";
import { t } from "../i18n.js";
import { readOpened, readProgrammes, readTemplates, type TemplateRow } from "../model.js";
import { anyObject, call, report } from "../ops.js";
import { PATHS, failed, loadDraft, queue } from "./common.js";

/** Mounts `/app/creator/new`. */
export function mountNew(): void {
  const { main, alert } = frame({ title: t.label("creator.new.title"), alertId: "creator-error" });
  const open = button({
    kind: "action",
    id: "creator-open",
    label: t.label("creator.new.open"),
    variant: "primary",
    onFailure: failed(alert),
    onPress: async () => {
      hush(alert);
      const o = await call("creator.open_draft", [], {}, (v) => readOpened(v) !== null);
      if (report(alert, o) || o.kind !== "done") return;
      const programme = readOpened(o.body);
      if (programme !== null) {
        go(PATHS.start(programme));
      }
    },
  });
  main.append(h("p", {}, [t.label("creator.new.intro")]), open);
  ready(main);
}

/**
 * The largest import document this page reads, in bytes. Interim,
 * pending Q24 and `fstp_import::ImportLimits`. The size is checked before
 * the file is read, so a larger file is never loaded.
 */
const MAX_DOCUMENT_BYTES = 1_000_000;

/**
 * The server's limit on a whole request body, in bytes
 * (`fstp_web::BODY_LIMIT`). JSON escaping grows the text, so a document
 * under the size above can still give a larger body. The encoded body
 * is checked against this limit, so such a document gets the size
 * message, not a generic refusal.
 */
const MAX_BODY_BYTES = 1_048_576;

/**
 * The text of `bytes` as strict UTF-8 (design section 3.3), or null. A
 * byte sequence that is not UTF-8 is refused, never replaced.
 */
function strictUtf8(bytes: ArrayBuffer): string | null {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Where a start leads: back to the set-up wizard's Programme stage when
 * the wizard opened this page (`?then=setup`, design doc 11 section 5),
 * else creator step 1.
 */
function afterStart(p: string): string {
  const then = new URLSearchParams(location.search).get("then");
  return then === "setup" ? `/app/programmes/${p}/setup/programme` : PATHS.step(p, "funder");
}

/** Mounts the starting point page of programme `p`. */
export function mountStart(p: string): void {
  const { main, alert } = frame({ title: t.label("creator.start.title"), alertId: "creator-error" });
  const write = queue();

  /** Applies `start` against the current revision, then opens step 1. */
  const apply = (start: Readonly<Record<string, unknown>>): Promise<void> =>
    write(async () => {
      hush(alert);
      const d = await loadDraft(p, alert);
      if (d === null) return;
      const o = await call("creator.apply_start", [p], { base: d.revision, start }, anyObject);
      if (report(alert, o)) return;
      go(afterStart(p));
    });

  // One choice of cards and one primary, Continue. The choice applies
  // only on Continue. Clone shows its source under the cards; import
  // leads to its own upload screen.
  const cards = h("div", { class: "start-cards", role: "radiogroup", "aria-labelledby": "start-cards-title", id: "creator-templates" });
  // A card is a radio with a title and a line, which the kit `choice`
  // does not take, so it stays its own label.
  const card = (kind: string, title: string, line: string, extra: Readonly<Record<string, string>> = {}): HTMLElement => {
    const id = `start-${kind}${extra["data-template"] === undefined ? "" : "-" + extra["data-template"]}`;
    const input = inputEl({ type: "radio", name: "start", id, value: kind });
    const label = h("label", { class: "start-card", for: id, "data-start": kind, ...extra }, [
      input, h("span", { class: "start-card__text" }, [h("strong", {}, [title]), h("small", {}, [line])]),
    ]);
    input.addEventListener("change", () => choose(kind, extra["data-template"] ?? null));
    return label;
  };
  let chosen: { kind: string; template: string | null } | null = null;
  const versions = new Map<string, number>();

  // Clone: the source is another programme of the same tenant (I-19).
  // The source select keeps its own label, which carries the field help.
  const cloneBox = h("div", { id: "clone-choice", class: "start-detail", hidden: true });
  let cloneSource: HTMLSelectElement | null = null;
  const loadClone = async (): Promise<void> => {
    const o = await call("creator.list_programmes", [], undefined, (v) => readProgrammes(v) !== null);
    if (report(alert, o) || o.kind !== "done") return;
    const rows = (readProgrammes(o.body) ?? []).filter((r) => r.id !== p);
    const select = selectEl({ id: "clone-source" }, rows.map((r) => h("option", { value: r.id }, [r.name])));
    cloneSource = rows.length === 0 ? null : select;
    cloneBox.replaceChildren(...labelWithHelp("clone-source", t.label("creator.start.clone_source"), "help.import.clone_source"), select);
    if (rows.length === 0) cloneBox.replaceChildren(h("p", {}, [t.label("creator.start.clone_none")]));
  };

  // Import: the document is untrusted data. Its values arrive as
  // proposals that a programme manager resolves one by one (I-65).
  const importBox = h("div", { id: "import-choice", class: "start-detail", hidden: true });
  const file = inputEl({ id: "import-file", type: "file", accept: ".md,.txt,text/markdown,text/plain" });
  importBox.append(
    ...labelWithHelp("import-file", t.label("creator.import.file"), "help.import.file"),
    file,
    h("p", { class: "fstp-hint" }, [t.label("creator.import.hint")]),
  );

  const next = button({ kind: "action", id: "creator-start-continue", label: t.label("creator.start.continue"), variant: "primary", onFailure: failed(alert), onPress: () => cont() });
  const upload = button({ kind: "action", id: "import-upload", label: t.label("creator.import.upload"), variant: "primary", onFailure: failed(alert), onPress: () => send() });
  const actions = h("div", { class: "question-actions" });
  // Back and the way back to the cards are the quiet underlined links of
  // the question pages, which no kit variant draws.
  const back = h("a", { href: `/app/programmes/${p}/setup/progress`, class: "question-back", id: "creator-start-back" }, [t.label("creator.start.back")]);
  const toCards = h("button", { type: "button", class: "question-link", id: "import-back" }, [t.label("creator.start.back")]);
  const intro = h("p", { class: "question-help", id: "start-cards-title" }, [t.label("creator.start.intro")]);
  /** Shows the cards, or the upload screen of an import. */
  const screen = (which: "cards" | "upload"): void => {
    const upl = which === "upload";
    const title = main.querySelector("h1");
    if (title !== null) title.textContent = upl ? t.label("creator.start.import") : t.label("creator.start.title");
    intro.textContent = upl ? t.label("creator.import.intro") : t.label("creator.start.intro");
    cards.toggleAttribute("hidden", upl);
    cloneBox.toggleAttribute("hidden", upl || chosen?.kind !== "clone");
    importBox.toggleAttribute("hidden", !upl);
    actions.replaceChildren(...(upl ? [upload, toCards] : [next, back]));
    if (upl) file.focus();
  };
  toCards.addEventListener("click", () => screen("cards"));
  const choose = (kind: string, template: string | null): void => {
    hush(alert);
    chosen = { kind, template };
    cloneBox.toggleAttribute("hidden", kind !== "clone");
    if (kind === "clone" && cloneBox.childElementCount === 0) void loadClone();
  };
  /** Continue: applies the chosen start, or opens the upload screen of an import. */
  async function cont(): Promise<void> {
    if (chosen === null) { warn(alert, t.label("creator.start.choose_first")); return; }
    if (chosen.kind === "import") { screen("upload"); return; }
    if (chosen.kind === "blank") { await apply({ kind: "blank" }); return; }
    if (chosen.kind === "template" && chosen.template !== null) {
      await apply({ kind: "template", template: chosen.template, version: versions.get(chosen.template) ?? 1 });
      return;
    }
    if (chosen.kind === "clone") {
      const source = cloneSource?.value ?? "";
      if (source === "") { warn(alert, t.label("creator.start.clone_none")); return; }
      await apply({ kind: "clone", source });
    }
  }
  /** Upload: checks the chosen document, then sends it. */
  async function send(): Promise<void> {
    hush(alert);
    const chosen = file.files?.item(0) ?? null;
    if (chosen === null) {
      warn(alert, t.label("creator.import.no_file"));
      return;
    }
    const name = chosen.name.toLowerCase();
    const media = name.endsWith(".md") || name.endsWith(".markdown") ? "text/markdown" : "text/plain";
    if (chosen.size > MAX_DOCUMENT_BYTES) {
      warn(alert, t.label("creator.import.too_large"));
      return;
    }
    const bytes = await chosen.arrayBuffer();
    // A file that grew after the size check is refused too.
    if (bytes.byteLength > MAX_DOCUMENT_BYTES) {
      warn(alert, t.label("creator.import.too_large"));
      return;
    }
    const text = strictUtf8(bytes);
    if (text === null) {
      warn(alert, t.label("creator.import.not_utf8"));
      return;
    }
    const body = { media, text };
    if (new TextEncoder().encode(JSON.stringify(body)).byteLength > MAX_BODY_BYTES) {
      warn(alert, t.label("creator.import.too_large"));
      return;
    }
    const o = await call("import.upload", [p], body, anyObject);
    if (report(alert, o)) return;
    go(PATHS.imports(p));
  }

  actions.replaceChildren(next, back);
  main.classList.add("question-page");
  main.append(
    intro,
    cards,
    cloneBox,
    importBox,
    actions,
  );

  void (async () => {
    const o = await call("creator.list_templates", [], undefined, (v) => readTemplates(v) !== null);
    if (report(alert, o) || o.kind !== "done") return;
    const rows: readonly TemplateRow[] = readTemplates(o.body) ?? [];
    for (const r of rows) versions.set(r.id, r.version);
    cards.replaceChildren(
      ...rows.map((r) => card("template", t.label("creator.start.template", { name: r.name, version: String(r.version) }), t.label("creator.start.template_line"), { "data-template": r.id })),
      card("blank", t.label("creator.start.blank"), t.label("creator.start.blank_line")),
      card("clone", t.label("creator.start.clone"), t.label("creator.start.clone_line")),
      card("import", t.label("creator.start.import"), t.label("creator.start.import_line")),
    );
    ready(main);
  })();
}
