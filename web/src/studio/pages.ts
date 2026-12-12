// The Planning Studio pages (`SPEC/12-journey-ui.md` section 8.2;
// `docs/design/05-programme-staff-studio.md`):
//
// - `/app/programmes/{p}/studio`, "Programme editor": one Continue to
//   the step to resume, then the steps under five plain headings with
//   each step's validation state, the starting point, the imported
//   values awaiting confirmation (I-65), the final report, the previews
//   and, once active, the calls a change affects (R-PG-04, I-12).
// - `/app/programmes/{p}/studio/approval`, "Approval and publication",
//   the seal ceremony: activation (I-66, I-67), then the approval and
//   publication of calls (R-PC-03), and the return-to-DRAFT note.
// - `/app/programmes/{p}/studio/guide`: the Guide for Applicants preview
//   of `creator.preview` (R-GA-01), as text blocks, never as markup.
//
// Every state comes from a server read. The server decides each
// command again, and a refusal shows in the page alert with its rule.
//
// Interim, pending Daniel: no read lists a programme's calls in DRAFT
// or APPROVED, and `call.draft` does not name the call it drew. The
// approval page lists the published calls `me.roles` names and takes
// the number of any other call. The lead holds this as a blocker.

import { h } from "../core/dom.js";
import { busy, frame, hush, ready, warn } from "../creator/frame.js";
import { t } from "../creator/i18n.js";
import { programmeName, readPreview, readProposals, type Draft, type ProposalRow, type Report } from "../creator/model.js";
import { anyObject, call, report } from "../creator/ops.js";
import { PATHS, link, loadDraft, loadReport } from "../creator/pages/common.js";
import { readMyRoles, type MyRoles } from "../home/model.js";
import { mayApproveCalls, readCallState, readImpact, readWaitingCalls, programmeCalls, stepStates, type CallRow } from "./model.js";
import {
  STUDIO_PATHS,
  activationPanel,
  callControls,
  callsPanel,
  changePanel,
  continueControl,
  gateLine,
  gateOf,
  impactPanel,
  importsPanel,
  programmeStatus,
  studioNav,
  callStateWords,
} from "./view.js";
import { section } from "../ui/layout.js";
import { badge } from "../ui/feedback.js";

/** The draft status as the studio names it. */
function statusOf(d: Draft): "draft" | "requested" | "active" {
  return d.status === "active" ? "active" : d.activationRequested ? "requested" : "draft";
}

/** "Call" and its number, for a call the cell sent no title of. */
function callName(c: string): string {
  return t.label("studio.calls.name", { call: c });
}

/** Mounts "Programme editor" of programme `p`. */
export function mountOverview(p: string): void {
  const { main, alert } = frame({ title: t.label("creator.studio.title"), alertId: "studio-error" });
  const status = h("p", { id: "studio-status", class: "programme-line" });
  const steps = h("div", { id: "studio-steps" });
  const reportBox = h("section", { id: "studio-report", "aria-labelledby": "studio-report-title" });
  const imports = h("div", {});
  const resume = h("div", { class: "question-actions studio-resume" });
  // Everything else about the programme, as one quiet list of rows under
  // the steps: each row names a place and links it.
  const more = h("div", { class: "studio-rows" });
  main.append(status, resume, steps, more);

  void (async () => {
    const d = await loadDraft(p, alert);
    if (d === null) return;
    const r = await loadReport(p, alert);
    const s = statusOf(d);
    status.setAttribute("data-status", s);
    // The programme by name, with its status as a badge; never its id.
    status.replaceChildren(
      h("span", { class: "programme-line__name" }, [programmeName(d) ?? t.label("creator.programme.untitled")]),
      badge({ tone: s === "active" ? "success" : "neutral", text: programmeStatus(s), data: { "data-condition": s === "active" ? "valid" : "unknown" } }),
    );
    const states = stepStates(r);
    // One primary: resume at the first open step that has not validated.
    const go = continueControl(p, states);
    resume.replaceChildren(...(go === null ? [] : [go]));
    steps.replaceChildren(studioNav(p, states));
    if (s === "draft") {
      more.append(
        section({
          id: "studio-start",
          titleId: "studio-start-title",
          title: t.label("studio.overview.start"),
          body: [
            h("p", {}, [t.label("studio.overview.start_intro"), " ", link(PATHS.start(p), t.label("studio.overview.start_link"))]),
          ],
        }),
      );
    }
    more.append(imports);
    const o = await call("import.list", [p], undefined, (v) => readProposals(v) !== null);
    const rows: ProposalRow[] | null = o.kind === "done" ? readProposals(o.body) : null;
    // With nothing imported there is nothing to say about imports.
    if (rows !== null && rows.length === 0) imports.remove();
    else imports.replaceWith(importsPanel(p, rows));
    reportBox.replaceChildren(
      h("h2", { id: "studio-report-title" }, [t.label("studio.overview.report")]),
      gateLine(r),
      h("p", {}, [link(STUDIO_PATHS.approval(p), t.label("studio.overview.approval_link"))]),
    );
    reportBox.setAttribute("data-gate", gateOf(r));
    more.append(
      reportBox,
      section({
        id: "studio-previews",
        titleId: "studio-previews-title",
        title: t.label("studio.overview.previews"),
        body: [
          h("p", {}, [link(STUDIO_PATHS.guide(p), t.label("studio.overview.guide_link"))]),
        ],
      }),
      // SA-12 (Daniel, 2026-11-15 night): every reader of this page may
      // set the programme up, a tenant admin included, so the other set-up
      // pages are one click away. The server decides each act again.
      section({
        id: "studio-more",
        titleId: "studio-more-title",
        title: t.label("studio.overview.more"),
        body: [
          h("ul", { class: "fstp-list" }, [
            h("li", {}, [link(STUDIO_PATHS.setupProgress(p), t.label("studio.overview.setup_link"), { id: "studio-setup-link" })]),
            h("li", {}, [link(STUDIO_PATHS.knockOuts(p), t.label("studio.overview.knock_outs_link"), { id: "studio-knock-outs-link" })]),
            h("li", {}, [link(PATHS.people(p), t.label("studio.overview.people_link"), { id: "studio-people-link" })]),
          ]),
        ],
      }),
    );
    if (s === "active") {
      // The impact read runs when asked, since the cell cannot answer it
      // yet for a programme with calls (a blocker of lane studio).
      const show = h("button", { type: "button", "data-action": "show-impact" }, [t.label("studio.impact.show")]);
      const panel = impactPanel(undefined, callName);
      panel.append(show);
      show.addEventListener(
        "click",
        busy(show, async () => {
          const io = await call("creator.impact", [p], undefined, (v) => readImpact(v) !== null);
          panel.replaceWith(impactPanel(io.kind === "done" ? readImpact(io.body) : null, callName));
        }),
      );
      more.append(panel);
    }
    ready(main);
  })();
}

/** Reads the state of each published call in `calls`. A call the read refuses is left out. */
async function callRows(calls: readonly string[]): Promise<CallRow[]> {
  const out: CallRow[] = [];
  for (const c of calls) {
    const o = await call("calls.get", [c], undefined, (v) => readCallState(v) !== null);
    const r = o.kind === "done" ? readCallState(o.body) : null;
    if (r !== null) out.push(r);
  }
  return out;
}

/** Mounts "Approval and publication" of programme `p`. */
export function mountApproval(p: string): void {
  const { main, alert } = frame({ title: t.label("studio.title.approval"), alertId: "studio-error" });
  const activation = h("div", {});
  const calls = h("div", {});
  main.append(
    h("p", {}, [link(STUDIO_PATHS.overview(p), t.label("studio.back"))]),
    activation,
    calls,
    changePanel(),
  );

  const wire = (controls: ReturnType<typeof callControls>): void => {
    const number = (): string | null => {
      const v = controls.number instanceof HTMLInputElement ? controls.number.value.trim() : "";
      if (!/^[0-9]{1,20}$/.test(v)) {
        warn(alert, t.label("studio.calls.no_number"));
        return null;
      }
      return v;
    };
    const act = (button: HTMLElement, op: string, done: string): void => {
      button.addEventListener(
        "click",
        busy(button, async () => {
          hush(alert);
          controls.status.textContent = "";
          const c = number();
          if (c === null) return;
          const o = await call(op, [c], {}, anyObject);
          if (report(alert, o)) return;
          controls.status.textContent = t.label(done);
        }),
      );
    };
    act(controls.approve, "call.approve", "studio.calls.approved");
    act(controls.publish, "call.publish", "studio.calls.published");
  };

  void (async () => {
    const d = await loadDraft(p, alert);
    const r: Report | null = d === null ? null : await loadReport(p, alert);
    if (d !== null) activation.replaceWith(activationPanel(p, r, statusOf(d)));
    // `me.roles` through the creator's own call, so the creator bundle
    // reads only the generated operation table. A failed read leaves the
    // call controls out, and the page is still ready.
    const o = await call("me.roles", [], undefined, (v) => readMyRoles(v) !== null);
    const roles: MyRoles | null = o.kind === "done" ? readMyRoles(o.body) : null;
    if (roles !== null) {
      const controls = callControls();
      wire(controls);
      const rows = await callRows(programmeCalls(roles, p));
      const panel = callsPanel(roles, p, rows, (c) => roles.titles.get(c) ?? callName(c), controls.root);
      calls.replaceWith(panel);
      // Lane m4/fast-flow: the calls waiting for their approval or
      // publication, from `call.list`, so a programme manager reaches a
      // DRAFT call by clicking. The first one fills in the call number.
      // SA-12: a tenant admin drafts calls, so it sees the list too. Only
      // a programme manager has the number filled in, since only a manager
      // approves or publishes (R-PC-03).
      const approves = mayApproveCalls(roles, p);
      if (approves || roles.tenantAdmin) {
        const w = await call("call.list", [p], undefined, (v) => readWaitingCalls(v) !== null);
        const waiting = w.kind === "done" ? (readWaitingCalls(w.body) ?? []) : [];
        const list = panel.querySelector("#seal-call-list");
        for (const c of waiting) {
          list?.append(h("li", { "data-call": c.call, "data-state": c.state }, [t.label("studio.calls.waiting", { call: callName(c.call), state: callStateWords(c.state) })]));
        }
        const first = waiting[0];
        if (approves && first !== undefined && controls.number instanceof HTMLInputElement && controls.number.value === "") {
          controls.number.value = first.call;
          controls.root.prepend(h("p", { "data-note": "prefilled" }, [t.label("studio.calls.prefilled")]));
        }
      }
    }
    if (d !== null) ready(main);
  })();
}

/** Mounts the Guide for Applicants preview of programme `p`. */
export function mountGuide(p: string): void {
  const { main, alert } = frame({ title: t.label("studio.guide.title"), alertId: "studio-error" });
  const region = h("section", { id: "preview-guide", "aria-labelledby": "preview-guide-title", class: "fstp-preview" });
  main.append(
    h("p", {}, [link(STUDIO_PATHS.overview(p), t.label("studio.back"))]),
    h("p", {}, [t.label("studio.guide.intro")]),
    h("h2", { id: "preview-guide-title" }, [t.label("creator.preview.guide")]),
    region,
  );
  void (async () => {
    const o = await call("creator.preview", [p, "guide"], undefined, (v) => readPreview(v) !== null);
    if (report(alert, o) || o.kind !== "done") {
      region.replaceChildren(h("p", {}, [t.label("creator.preview.unavailable")]));
      return;
    }
    const blocks = readPreview(o.body) ?? [];
    region.replaceChildren(
      ...blocks.map((b) =>
        b.kind === "heading" ? h("h3", {}, [b.text]) : b.kind === "item" ? h("p", { class: "fstp-item" }, [b.text]) : h("p", {}, [b.text]),
      ),
    );
    ready(main);
  })();
}
