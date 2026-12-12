// `tenant.list_admins` asks the vault once per administrator, so the server
// charges each read against the H-07 limit of the person reading. The
// onboarding pages, the review page and Home share one answer for a short
// while instead of reading again on every screen.
import { call, type Outcome } from "../creator/ops.js";
import { readAdmins, record } from "./model.js";

/** How long a successful read is reused, in milliseconds. */
export const ADMINS_FRESH_MS = 60_000;

/** Accepts the admin list with its optional open-invitation flag. */
export function acceptAdmins(v: unknown): boolean {
  const open = record(v)?.["invitation_open"];
  return readAdmins(v) !== null && (open === undefined || typeof open === "boolean");
}

/** A read shared by its callers while fresh. A failed read is never shared. */
export function sharedRead<T>(load: () => Promise<T>, ok: (value: T) => boolean, freshMs: number, clock: () => number) {
  let held: { readonly at: number; readonly reading: Promise<T> } | null = null;
  return {
    read(): Promise<T> {
      const now = clock();
      if (held !== null && now - held.at < freshMs) return held.reading;
      const reading = load().then((value) => {
        if (!ok(value) && held?.reading === reading) held = null;
        return value;
      });
      held = { at: now, reading };
      return reading;
    },
    forget(): void {
      held = null;
    },
  };
}

const admins = sharedRead<Outcome>(
  () => call("tenant.list_admins", [], undefined, acceptAdmins),
  (o) => o.kind === "done",
  ADMINS_FRESH_MS,
  () => Date.now(),
);

/** The tenant's administrators, read at most once while the last answer is fresh. */
export function adminList(): Promise<Outcome> {
  return admins.read();
}

/** Drops the shared answer after a change to the administrators or their invitation. */
export function forgetAdmins(): void {
  admins.forget();
}
