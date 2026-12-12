// The logo controls of the tenant admin's branding page (ADR-030; I-68,
// R-WL-03): the organisation's logo and each programme's, in light and
// dark mode.
//
// For each slot the admin sees the logo in force on the light and the
// dark header, picks a file, sees it on both headers at once, reads a
// plain message when the file cannot be used, and saves it with one
// button (`tenant.branding.set_logo`, which asks for a step-up). The
// preview is drawn on a canvas from the browser's own decoding, so no
// `blob:` image and no tenant markup reach the page.

import { h, type Child } from "../../core/dom.js";
import type { I18n, Label } from "../../core/i18n.js";
import { act, anyObject } from "../../grant/kit.js";
import { readOp, type Frame, type PageEnv } from "../../reviewer/kit.js";
import { emptyState } from "../../ui/feedback.js";
import {
  HEADER,
  type LogoMode,
  type LogoProblem,
  type LogosView,
  type StoredLogo,
  decodeLogos,
  fileProblem,
  logoBody,
  logoContrast,
  ratioText,
  lowContrast,
  sizeOk,
  sniff,
  toBase64,
} from "./logos.js";
import { button } from "../../ui/button.js";
import { card } from "../../ui/layout.js";

const MODES: readonly LogoMode[] = ["light", "dark"];

/** The widest preview, in CSS pixels. */
const PREVIEW_WIDTH = 240;
/** The preview height, as the top bar draws a logo. */
const PREVIEW_HEIGHT = 32;

/** One decoded, checked file. */
interface Chosen {
  readonly bytes: Uint8Array;
  readonly bitmap: ImageBitmap;
}

/** The logo in force, on the light and the dark header, with the cell's contrast advice for the slot's `mode`. */
function current(t: I18n, logo: StoredLogo | null, mode: LogoMode): Child[] {
  if (logo === null) {
    return [emptyState({ title: t.label("admin.branding.logos.none_title"), text: t.label("admin.branding.logos.none"), attrs: { "data-logo-none": "" } })];
  }
  const out: Child[] = [
    h(
      "div",
      { class: "logo-previews" },
      MODES.map((m) =>
        h("div", { class: `logo-swatch logo-swatch--${m}` }, [h("img", { src: logo.path, alt: "", class: "logo-preview" })]),
      ),
    ),
  ];
  // I-70: the cell's advice, never a refusal (ADR-030 lead reading of 2026-11-22).
  if (logo.contrast !== null) {
    out.push(h("p", { class: "text-sm", "data-contrast": logo.contrast }, [t.label("admin.branding.logos.contrast", { ratio: ratioText(logo.contrast) })]));
  }
  if (logo.advice) {
    out.push(h("p", { class: "text-sm", "data-advice": "low" }, [t.label(`admin.branding.logos.low_contrast_${mode}`)]));
  }
  if (!logo.pdf) {
    out.push(h("p", { class: "text-sm" }, [t.label("admin.branding.logos.no_pdf")]));
  }
  if (!logo.email) {
    out.push(h("p", { class: "text-sm" }, [t.label("admin.branding.logos.no_email")]));
  }
  return out;
}

/** Draws `bitmap` scaled into a canvas on the header colour of `mode`, and returns its contrast there. */
function draw(bitmap: ImageBitmap, mode: LogoMode): { readonly canvas: HTMLElement; readonly contrast: number } {
  const scale = Math.min(PREVIEW_HEIGHT / bitmap.height, PREVIEW_WIDTH / bitmap.width);
  const w = Math.max(1, Math.round(bitmap.width * scale));
  const hgt = Math.max(1, Math.round(bitmap.height * scale));
  const canvas = h("canvas", { width: String(w), height: String(hgt), class: "logo-preview", "aria-hidden": "true" });
  let contrast = 1;
  if (canvas instanceof HTMLCanvasElement) {
    const ctx = canvas.getContext("2d");
    if (ctx !== null) {
      // The contrast reads the logo alone, then the header goes under it.
      ctx.drawImage(bitmap, 0, 0, w, hgt);
      contrast = logoContrast(ctx.getImageData(0, 0, w, hgt).data, HEADER[mode]);
      ctx.globalCompositeOperation = "destination-over";
      const [r, g, b] = HEADER[mode];
      ctx.fillStyle = `rgb(${r}, ${g}, ${b})`;
      ctx.fillRect(0, 0, w, hgt);
    }
  }
  return { canvas, contrast };
}

/** The PNG of a decoded `bitmap`, drawn on a canvas and written by the browser. */
async function asPng(bitmap: ImageBitmap): Promise<Uint8Array | null> {
  const canvas = h("canvas", { width: String(bitmap.width), height: String(bitmap.height) });
  if (!(canvas instanceof HTMLCanvasElement)) {
    return null;
  }
  const ctx = canvas.getContext("2d");
  if (ctx === null) {
    return null;
  }
  ctx.drawImage(bitmap, 0, 0);
  const blob = await new Promise<Blob | null>((done) => canvas.toBlob(done, "image/png"));
  return blob === null ? null : new Uint8Array(await blob.arrayBuffer());
}

/**
 * Reads and checks `file`, or names its problem. A WebP file is decoded
 * by the browser and written again as PNG here, since the cell takes PNG
 * only (ADR-030 lead reading of 2026-11-22). The size bound applies to
 * the PNG that is sent.
 */
async function choose(file: File): Promise<Chosen | LogoProblem> {
  const original = new Uint8Array(await file.arrayBuffer());
  const format = sniff(original);
  if (format === null) {
    return "wrong_type";
  }
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(new Blob([original]));
  } catch {
    return "unreadable";
  }
  if (!sizeOk(bitmap.width, bitmap.height)) {
    return "dimensions";
  }
  const bytes = format === "png" ? original : await asPng(bitmap);
  if (bytes === null) {
    return "unreadable";
  }
  const problem = fileProblem(bytes.length, sniff(bytes));
  if (problem !== null) {
    return problem;
  }
  return { bytes, bitmap };
}

/** The control of one slot: the logo in force, a file picker, the preview, and save and remove. */
function slot(
  env: PageEnv,
  t: I18n,
  f: Frame,
  programme: string | null,
  mode: LogoMode,
  logo: StoredLogo | null,
  refresh: () => Promise<void>,
): HTMLElement {
  const id = `logo-${programme ?? "tenant"}-${mode}`;
  const input = h("input", { type: "file", id, accept: "image/png,image/webp" });
  const preview = h("div", { class: "logo-chosen", "aria-live": "polite" });
  const save = button({ kind: "plain", id: `${id}-save`, label: t.label("admin.branding.logos.save"), variant: "secondary" });
  save.className = "fstp-primary";
  save.disabled = true;
  let chosen: Chosen | null = null;
  input.addEventListener("change", () => {
    const file = input instanceof HTMLInputElement ? (input.files?.[0] ?? null) : null;
    chosen = null;
    save.disabled = true;
    preview.replaceChildren();
    if (file === null) {
      return;
    }
    void choose(file).then((c) => {
      if (typeof c === "string") {
        preview.replaceChildren(h("p", { class: "fstp-error", role: "alert" }, [t.label(`admin.branding.logos.${c}`)]));
        return;
      }
      chosen = c;
      save.disabled = false;
      const drawn = MODES.map((m) => ({ m, ...draw(c.bitmap, m) }));
      const notes: Child[] = [];
      for (const d of drawn) {
        if (lowContrast(d.contrast)) {
          notes.push(h("p", { class: "text-sm" }, [t.label(`admin.branding.logos.low_contrast_${d.m}`)]));
        }
      }
      preview.replaceChildren(
        h("p", {}, [t.label("admin.branding.logos.preview")]),
        h(
          "div",
          { class: "logo-previews" },
          drawn.map((d) => h("div", { class: `logo-swatch logo-swatch--${d.m}` }, [d.canvas])),
        ),
        ...notes,
      );
    });
  });
  const send = async (image: string | null, done: Label): Promise<void> => {
    f.clearAlert();
    const r = await act(env, "tenant.branding.set_logo", {}, logoBody(mode, programme, image), anyObject);
    if (!r.ok) {
      if (r.problem.kind === "refused" && r.problem.rule === "I-68") {
        f.alert(t.label("admin.branding.logos.refused"));
      } else {
        f.problem(r.problem);
      }
      return;
    }
    f.status(done);
    await refresh();
  };
  save.addEventListener("click", () => {
    if (chosen === null) {
      return;
    }
    save.disabled = true;
    void send(toBase64(chosen.bytes), t.label("admin.branding.logos.saved")).finally(() => {
      save.disabled = chosen === null;
    });
  });
  const controls: Child[] = [
    h("label", { for: id }, [t.label("admin.branding.logos.choose")]),
    input,
    preview,
    save,
  ];
  if (logo !== null) {
    const remove = button({ kind: "plain", id: `${id}-remove`, label: t.label("admin.branding.logos.remove"), variant: "secondary" });
    remove.addEventListener("click", () => {
      remove.disabled = true;
      void send(null, t.label("admin.branding.logos.removed")).finally(() => {
        remove.disabled = false;
      });
    });
    controls.push(remove);
  }
  return h("div", { class: "logo-slot", "data-slot": id }, [
    h("h4", {}, [t.label(`admin.branding.logos.${mode}`)]),
    ...current(t, logo, mode),
    ...controls,
  ]);
}

/** One owner's light and dark slots. */
function owner(
  env: PageEnv,
  t: I18n,
  f: Frame,
  title: Label,
  programme: string | null,
  light: StoredLogo | null,
  dark: StoredLogo | null,
  refresh: () => Promise<void>,
): HTMLElement {
  return h("div", { class: "logo-owner" }, [
    h("h3", {}, [title]),
    slot(env, t, f, programme, "light", light, refresh),
    slot(env, t, f, programme, "dark", dark, refresh),
  ]);
}

/** The body of the section for the logos in force. A programme manager's page (`tenantSlots` false) offers the programme's slots only. */
function body(env: PageEnv, t: I18n, f: Frame, v: LogosView, refresh: () => Promise<void>, tenantSlots: boolean): Child[] {
  return [
    h("p", {}, [t.label("admin.branding.logos.intro")]),
    ...(tenantSlots
      ? [owner(env, t, f, t.label("admin.branding.logos.tenant"), null, v.tenant.light, v.tenant.dark, refresh)]
      : []),
    ...v.programmes.map((p) =>
      owner(env, t, f, t.label("admin.branding.logos.programme", { name: p.name }), p.programme, p.light, p.dark, refresh),
    ),
    h("p", { class: "text-sm" }, [t.label("admin.branding.logos.emblem_note")]),
  ];
}

/**
 * The logos section of a page. It reads the logos in force and renders
 * again after each change. With no `programme` it is the tenant admin's
 * section (`tenant.branding.logos`). With one it is that programme's
 * managers' section (`programme.logos`), which sets that programme's
 * slots only (ADR-030, lead reading of 2026-11-22).
 */
export function logosSection(env: PageEnv, t: I18n, f: Frame, programme: string | null = null): HTMLElement {
  const holder = h("div", { class: "logo-section" }, [h("p", {}, [t.label("admin.branding.logos.loading")])]);
  const unavailable = (): void => {
    holder.replaceChildren(h("p", {}, [t.label("admin.branding.logos.unavailable")]));
  };
  const refresh = async (): Promise<void> => {
    const r =
      programme === null
        ? await readOp(env, "tenant.branding.logos", {}, (x): x is unknown => decodeLogos(x) !== null)
        : await readOp(env, "programme.logos", { programme }, (x): x is unknown => decodeLogos(x) !== null);
    const v = r.ok ? decodeLogos(r.data) : null;
    if (v === null) {
      unavailable();
      return;
    }
    holder.replaceChildren(...body(env, t, f, v, refresh, programme === null));
  };
  refresh().catch(unavailable);
  return card({ id: "branding-logos", titleId: "branding-logos-heading", title: t.label("admin.branding.logos.heading"), body: [holder] });
}
