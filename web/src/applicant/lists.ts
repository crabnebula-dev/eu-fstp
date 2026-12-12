// The caller's proposals (`proposal.list_own`) and notices (`me.notices`;
// R-EV-04, R-IR-02).
//
// A notice is listed with its record kind in `data-kind` and a link to
// its proposal. Sending by email within P-08 arrives with M6.

import { h } from "../core/dom.js";
import { call } from "./client.js";
import { APP, dayTime, frame, run, showFailure, t } from "./ui.js";
import { type Notice, decodeNotices, decodeOwnProposals } from "./wire.js";
import { emptyState } from "../ui/feedback.js";
import { button } from "../ui/button.js";
import { stateBadge } from "../ui/format.js";
import { resourceList } from "../ui/list.js";

/** Mounts the list of the caller's proposals. */
export function mountProposals(): void {
  const f = frame(t("proposals.title"));
  run(f, async () => {
    const r = await call("proposal.list_own", {}, undefined, decodeOwnProposals);
    if (!r.ok) {
      showFailure(f, r.failure);
      return;
    }
    // One row per proposal: its title as the link, its state on the right
    // in words with the formal name kept (I-96).
    f.main.append(
      resourceList({
        id: "proposals-list",
        label: t("proposals.title"),
        items: r.value,
        item: (p) => ({
          data: { "data-state": p.state },
          title: p.title === "" ? t("proposal.untitled") : p.title,
          href: APP.proposal(p.proposal),
          actions: [stateBadge(p.state)],
        }),
        empty: { icon: "file-text", title: t("proposals.empty_title"), text: t("proposals.empty"), actions: [button({ kind: "link", href: APP.calls, label: t("proposals.empty_action"), variant: "primary" })] },
      }),
    );
  });
}

function noticeText(n: Notice): string {
  return n.kind === "ProposalOutcome" || n.kind === "IrcConcern" ? t(`notice.${n.kind}`) : t("notice.other");
}

/** Mounts the list of the caller's notices. */
export function mountNotices(): void {
  const f = frame(t("notices.title"));
  run(f, async () => {
    const r = await call("me.notices", {}, undefined, decodeNotices);
    if (!r.ok) {
      showFailure(f, r.failure);
      return;
    }
    if (r.value.length === 0) {
      f.main.append(emptyState({ icon: "bell", title: t("notices.empty_title"), text: t("notices.empty") }));
    }
    f.main.append(
      h(
        "ul",
        { id: "notices-list", class: "fstp-list" },
        r.value.map((n) => {
          const kids: (HTMLElement | string)[] = [h("p", {}, [noticeText(n)])];
          if (n.day !== undefined) {
            kids.push(h("p", { class: "fstp-meta" }, [t("notice.day"), " ", dayTime(n.day)]));
          }
          if (n.proposal !== undefined) {
            kids.push(h("p", {}, [h("a", { href: APP.proposal(n.proposal) }, [t("notice.open")])]));
          }
          return h("li", { "data-kind": n.kind }, kids);
        }),
      ),
    );
  });
}
