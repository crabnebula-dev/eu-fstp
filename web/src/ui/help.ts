import { h } from "../core/dom.js";
import { createI18n } from "../core/i18n.js";
import { HELP_CATALOGUE } from "../help/messages.en.js";

const ht = createI18n({ catalogues: [HELP_CATALOGUE], locale: HELP_CATALOGUE.locale });

/** An "i" button and the help region it shows and hides. */
export interface Help {
  readonly button: HTMLElement;
  readonly region: HTMLElement;
}

/**
 * The button and region of help text `text` for the field labelled
 * `field`. `base` is an identifier unique on the page; the region's id is
 * `<base>-help`.
 */
export function helpToggle(base: string, field: string, text: string): Help {
  return disclosure(base, ht.label("help.about", { field }), text);
}

function disclosure(base: string, name: string, text: string): Help {
  const id = `${base}-help`;
  const region = h("div", { id, class: "fstp-help", hidden: true }, [h("p", {}, [text])]);
  const button = h("button", {
    type: "button",
    class: "fstp-info",
    "aria-label": name,
    "aria-expanded": "false",
    "aria-controls": id,
  });
  button.addEventListener("click", () => {
    const open = button.getAttribute("aria-expanded") !== "true";
    button.setAttribute("aria-expanded", open ? "true" : "false");
    region.toggleAttribute("hidden", !open);
  });
  return { button, region };
}

/** Programme parameter references live inside their field help. */
export function fieldHelp(base: string, name: string, text: string, key: string): Help {
  const help = helpToggle(base, name, text);
  const parameter = /\.p(\d{2})_/.exec(key)?.[1];
  if (parameter) help.region.append(h("small", {}, [ht.label("help.reference", { ref: `P-${parameter}` })]));
  return help;
}

let sequence = 0;

/** A support reference for an access or separation-of-duties decision. */
export function ruleHelp(rule: string | null): HTMLElement[] {
  if (rule === null || !/^(?:(?:I|P|H|SoD|TH|SA|R-[A-Z]{2})-\d{2}|ADR-\d{3}|SA-11-unique)$/.test(rule) || rule === "ADR-021") return [];
  const help = disclosure(`rule-reference-${++sequence}`, ht.label("help.decision"), ht.label("help.reference", { ref: rule }));
  return [help.button, help.region];
}
