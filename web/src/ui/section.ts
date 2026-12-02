// A part of a page that loads on its own (ADR-014, R-NF-03).
//
// A page with several reads draws each part as its read answers. A read
// that fails shows its reason and a Retry button in that part only, so
// one failed read never blanks the rest of the page. While a part loads
// it shows placeholder lines and carries `aria-busy="true"`.
//
// The failure goes in a `role="status"` callout of the part. The page's
// own alert region stays for refusals of what the person did, so a page
// never shows two alerts at once.

import { h } from "../core/dom.js";
import { button, callout, skeleton } from "./kit.js";

/** The words a loading part shows. */
export interface SectionWords {
  /** The line above the reason when the read failed. */
  readonly failed: string;
  /** The text of the Retry button. */
  readonly retry: string;
}

/** What `loadSection` needs. */
export interface SectionOptions<T> {
  /**
   * Reads the part's data. It writes the reason of a failure in `why`
   * and answers null, or answers the data.
   */
  readonly load: (why: HTMLElement) => Promise<T | null>;
  /** The part's content for the data. */
  readonly render: (value: T) => readonly HTMLElement[];
  readonly words: SectionWords;
  /** Aborted once the page is left: nothing more is drawn after that. */
  readonly signal: AbortSignal;
  /** Placeholder lines while it loads. */
  readonly lines?: number;
}

/**
 * Loads one part into `box`: placeholder lines, then the content, or the
 * failure with a Retry button that loads the part again. It answers the
 * data, or null when the read failed or the page was left. It never
 * throws: a `load` or `render` that throws counts as a failed read.
 */
export async function loadSection<T>(box: HTMLElement, opts: SectionOptions<T>): Promise<T | null> {
  if (opts.signal.aborted) return null;
  box.setAttribute("aria-busy", "true");
  box.replaceChildren(skeleton(opts.lines ?? 3));
  const why = h("span", { class: "ui-callout__detail" });
  let value: T | null = null;
  let content: readonly HTMLElement[] | null = null;
  try {
    value = await opts.load(why);
    if (value !== null && !opts.signal.aborted) content = opts.render(value);
  } catch {
    value = null;
    content = null;
  }
  if (opts.signal.aborted) return null;
  box.removeAttribute("aria-busy");
  if (value !== null && content !== null) {
    box.replaceChildren(...content);
    return value;
  }
  const retry = button(opts.words.retry, "secondary", { "data-retry": "true" });
  retry.addEventListener("click", () => {
    void loadSection(box, opts);
  });
  box.replaceChildren(
    callout("error", [h("p", { class: "ui-callout__title" }, [opts.words.failed]), h("p", {}, [why]), retry], {
      role: "status",
      "data-load-failed": "true",
    }),
  );
  return null;
}
