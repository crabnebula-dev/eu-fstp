// The review step, `/app/programmes/{p}/creator/review` (R-PG-01,
// R-PG-03, I-66; M4 design sections 2.2 J1 and 3.2).
//
// - `#report` lists every result of the validation report. A warning not
//   yet acknowledged at the report's revision has
//   `[data-action="acknowledge"]`. A failure has none: an
//   acknowledgement never clears a failure.
// - `#preview-guide`, `#preview-public` and `#preview-contract` show the
//   previews as text, never as markup.
// - The step navigation is the Planning Studio's, drawn from the report
//   (`SPEC/12-journey-ui.md` section 8.2).
// - `#request-activation` stays disabled until the report is clean
//   (`activationGate`). The server checks again at the request, and the
//   approval recomputes the report over fresh probes.
//
// The report, the previews and the request are built by `reviewParts`,
// which the set-up wizard's Review and confirm stage uses too
// (`docs/design/11-programme-setup-wizard.md` section 7), so both pages
// run the same logic.

import { h } from "../../core/dom.js";
import { button } from "../../ui/button.js";
import { progressBar } from "../../ui/kit.js";
import { frame, hush, ready } from "../frame.js";
import { t } from "../i18n.js";
import { CREATOR_STEPS, activationGate, activationSummaryKey, readPreview, type Draft, type Report, type ReportResult } from "../model.js";
import { anyObject, call, report } from "../ops.js";
import { stepStates } from "../../studio/model.js";
import { notOpenNote } from "../../studio/view.js";
import { checkSummary, checkText, failed, loadDraft, loadReport, overviewLink, queue, stepTitle } from "./common.js";

const PREVIEWS = [
  ["guide", "preview-guide"],
  ["public", "preview-public"],
  ["contract", "preview-contract"],
] as const;

/** The parts of a review: the report, the previews and the activation request. */
export interface ReviewParts {
  /** `#report-summary`, the counts of failures and open warnings. */
  readonly summary: HTMLElement;
  /** `#report`, one item per result. */
  readonly list: HTMLElement;
  /** One titled region per preview. */
  readonly previews: readonly HTMLElement[];
  /** `#request-activation`. */
  readonly request: HTMLElement;
  /** `#activation-status`. */
  readonly status: HTMLElement;
  /** The report as last read, or null. */
  current(): Report | null;
  /** Reads the draft, the report and the previews. The draft is null when its read failed. */
  load(): Promise<{ readonly draft: Draft | null; readonly report: Report | null }>;
}

/**
 * The review parts of programme `p`. Refusals show in `alert`, and every
 * write runs through `write`. `onRequested` runs once a request was
 * accepted, and `onReport` each time the report is drawn.
 */
export function reviewParts(
  p: string,
  alert: HTMLElement,
  write: (run: () => Promise<void>) => Promise<void>,
  opts: { readonly onRequested?: () => void; readonly onReport?: (r: Report | null) => void } = {},
): ReviewParts {
  const list = h("ul", { id: "report", "aria-labelledby": "report-title" });
  const summary = h("p", { id: "report-summary", role: "status" });
  const status = h("p", { id: "activation-status", role: "status" });
  const request = button({
    kind: "action",
    id: "request-activation",
    label: t.label("creator.review.request"),
    variant: "primary",
    disabled: true,
    onFailure: failed(alert),
    onPress: () =>
      write(async () => {
        const rev = current?.revision;
        if (rev === undefined) return;
        hush(alert);
        const o = await call("creator.request_activation", [p], { revision: rev }, anyObject);
        if (report(alert, o)) return;
        status.setAttribute("data-status", "requested");
        status.textContent = t.label("creator.review.requested");
        opts.onRequested?.();
      }),
  });
  let current: Report | null = null;
  /** Acknowledgements sent or waiting. */
  let inflight = 0;

  const gate = (): void => {
    const results = current?.results ?? [];
    const g = activationGate(results);
    summary.textContent = t.label(activationSummaryKey(g));
    if (current !== null && g.canRequest) {
      request.removeAttribute("disabled");
    } else {
      request.setAttribute("disabled", "");
    }
  };

  const item = (r: ReportResult): HTMLElement => {
    const li = h(
      "li",
      { "data-check": r.check, "data-severity": r.severity, "data-acknowledged": r.acknowledged ? "true" : "false" },
      [
        h("strong", {}, [r.severity === "failure"
            ? t.label("creator.severity.failure")
            : t.label(r.acknowledged ? "creator.severity.acknowledged" : "creator.severity.warning")]),
        " ",
        ...checkSummary(r),
      ],
    );
    if (r.severity === "warning" && !r.acknowledged) {
      const ack = button({
        kind: "plain",
        data: { "data-action": "acknowledge" },
        label: t.label("creator.review.acknowledge", { check: checkText(r.check, []) }),
        variant: "secondary",
      });
      ack.addEventListener("click", () => {
        if (current === null) return;
        // Shown as acknowledged at once, so it cannot be pressed twice.
        ack.remove();
        li.setAttribute("data-acknowledged", "true");
        const acked = { ...r, acknowledged: true };
        replace(r, acked);
        inflight += 1;
        void write(async () => {
          try {
            const rev = current?.revision;
            if (rev === undefined) return;
            hush(alert);
            const o = await call("creator.acknowledge", [p], { revision: rev, warning: r.key }, anyObject);
            if (report(alert, o)) {
              li.setAttribute("data-acknowledged", "false");
              li.append(ack);
              replace(acked, r);
              return;
            }
            // The acknowledgement is a record on the draft, so the report
            // has a new revision. The list is drawn again from the server
            // once no other acknowledgement waits.
            const fresh = await loadReport(p, alert);
            if (fresh !== null && current !== null) {
              current = inflight > 1 ? { revision: fresh.revision, results: current.results } : fresh;
              if (inflight === 1) renderReport();
            }
          } finally {
            inflight -= 1;
          }
        });
      });
      li.append(" ", ack);
    }
    return li;
  };

  const replace = (from: ReportResult, to: ReportResult): void => {
    if (current === null) return;
    current = { revision: current.revision, results: current.results.map((x) => (x === from ? to : x)) };
    gate();
  };

  const renderReport = (): void => {
    const results = current?.results ?? [];
    list.replaceChildren(...results.map(item));
    if (results.length === 0) {
      list.append(h("li", {}, [t.label("creator.review.clean")]));
    }
    gate();
    opts.onReport?.(current);
  };

  const regions = PREVIEWS.map(([kind, id]) => {
    const region = h("section", { id, "aria-labelledby": `${id}-title`, class: "fstp-preview" });
    return { kind, id, region };
  });
  const previews = regions.map((x) =>
    h("div", {}, [
      h("h3", { id: `${x.id}-title` }, [
        x.kind === "guide"
          ? t.label("creator.preview.guide")
          : x.kind === "public"
            ? t.label("creator.preview.public")
            : t.label("creator.preview.contract"),
      ]),
      x.region,
    ]),
  );

  const load = async (): Promise<{ readonly draft: Draft | null; readonly report: Report | null }> => {
    const d = await loadDraft(p, alert);
    if (d !== null && d.activationRequested) {
      status.setAttribute("data-status", "requested");
      status.textContent = t.label("creator.review.requested");
    }
    if (d !== null && d.status === "active") {
      status.setAttribute("data-status", "active");
      status.textContent = t.label("creator.review.active");
    }
    current = await loadReport(p, alert);
    renderReport();
    for (const x of regions) {
      const o = await call("creator.preview", [p, x.kind], undefined, (v) => readPreview(v) !== null);
      if (o.kind !== "done") {
        x.region.replaceChildren(h("p", {}, [t.label("creator.preview.unavailable")]));
        continue;
      }
      const blocks = readPreview(o.body) ?? [];
      x.region.replaceChildren(
        ...blocks.map((b) =>
          b.kind === "heading" ? h("h4", {}, [b.text]) : b.kind === "item" ? h("p", { class: "fstp-item" }, [b.text]) : h("p", {}, [b.text]),
        ),
      );
    }
    return { draft: d, report: current };
  };

  return { summary, list, previews, request, status, current: () => current, load };
}

/** Mounts the review page of programme `p`. */
export function mount(p: string): void {
  const s = CREATOR_STEPS.find((x) => x.id === "review");
  if (s === undefined) return;
  const { main, alert } = frame({ title: t.label("creator.step.review"), alertId: "creator-error" });
  document.title = stepTitle(s);
  main.classList.add("step-page");
  const notOpen = h("div", {});
  main.prepend(
    overviewLink(p),
    progressBar(s.number, CREATOR_STEPS.length, t.label("creator.step.of", { n: String(s.number), total: String(CREATOR_STEPS.length) }), "creator-step-progress"),
  );
  main.append(
    notOpen,
    h("p", { class: "question-help" }, [t.label("creator.intro.review")]),
  );
  /** Draws the step navigation from the report. */
  const showSteps = (current: Report | null): void => {
    const mine = stepStates(current).find((x) => x.id === "review");
    notOpen.replaceChildren(...(mine !== undefined && !mine.open ? [notOpenNote()] : []));
  };
  const write = queue();
  const parts = reviewParts(p, alert, write);

  // Plain headings, not kit sections: in the app shell a section drops
  // the top margin of its first heading, which would close up this page.
  main.append(
    h("h2", { id: "report-title" }, [t.label("creator.review.report")]),
    parts.summary,
    parts.list,
    h("h2", {}, [t.label("creator.review.previews")]),
    ...parts.previews,
    h("h2", {}, [t.label("creator.review.activation")]),
    h("p", {}, [t.label("creator.review.activation_intro")]),
    parts.request,
    parts.status,
  );

  void write(async () => {
    const { draft, report: r } = await parts.load();
    showSteps(r);
    if (draft !== null && r !== null) ready(main);
  });
}
