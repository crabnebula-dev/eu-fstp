// People on the onboarding pages, in words (R-NF-04, SA-11).
//
// The admin list carries a pseudonymous handle only. The display names
// come from `admin.members`, the tenant admins' member read (Personal
// class, web only, I-86), read once per page. A failed read shows the
// plain fallbacks, never an account number or handle.

import type { Label } from "../../core/i18n.js";
import { call } from "../../creator/ops.js";
import { decodeMembers } from "../../admin/team/model.js";
import { t } from "../i18n.js";
import type { AdminRow } from "../model.js";

/** Display names by account. */
export type Names = ReadonlyMap<string, string>;

/**
 * The names of `reply`, an `admin.members` reply: the display name,
 * else the email the members page shows beside it. Trimmed; a member
 * with neither is left out.
 */
export function namesOf(reply: unknown): Names {
  const members = decodeMembers(reply)?.members ?? [];
  const out = new Map<string, string>();
  for (const m of members) {
    const name = m.displayName?.trim() || m.email?.trim() || "";
    if (name !== "") out.set(m.account, name);
  }
  return out;
}

/** The display names of the organisation's members, or none when the read fails. */
export async function memberNames(): Promise<Names> {
  const o = await call("admin.members", [], undefined, (v) => decodeMembers(v) !== null);
  return o.kind === "done" ? namesOf(o.body) : new Map();
}

/** What a sentence calls a person it cannot name. */
export type Fallback = "first_admin" | "second_admin" | "other_admin" | "member" | "someone";

/**
 * `account` in words: "You" for the signed-in admin, else the display
 * name, else `fallback`. `start` gives the form that opens a sentence.
 */
export function personName(
  account: string | null,
  admins: readonly AdminRow[],
  names: Names,
  fallback: Fallback,
  start: boolean,
): Label {
  const form = start ? "start" : "inline";
  if (account !== null && admins.some((a) => a.current && a.account === account)) return t.label(`onboarding.person.you.${form}`);
  const name = account === null ? undefined : names.get(account);
  if (name !== undefined) return t.label("onboarding.person.name", { name });
  return t.label(`onboarding.person.${fallback}.${form}`);
}
