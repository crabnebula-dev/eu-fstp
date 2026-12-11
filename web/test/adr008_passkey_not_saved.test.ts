// A passkey a password manager cannot save (ADR-008). The browser ends the
// ceremony with the same error as a cancel, so enrolment says the passkey
// was not saved, while sign-in keeps the cancelled message.

import { Failure, assertion, registration } from "../src/auth/webauthn.js";
import { eq, test } from "./support/harness.js";

/** Runs `body` with a browser whose ceremonies fail with `error`. */
async function withBrowserFailing(error: Error, body: () => Promise<void>): Promise<void> {
  const g = globalThis as Record<string, unknown>;
  const before = {
    credential: Object.getOwnPropertyDescriptor(g, "PublicKeyCredential"),
    navigator: Object.getOwnPropertyDescriptor(g, "navigator"),
  };
  const fail = async (): Promise<never> => {
    throw error;
  };
  Object.defineProperty(g, "PublicKeyCredential", {
    configurable: true,
    value: Object.assign(function PublicKeyCredential() {}, {
      parseRequestOptionsFromJSON: (o: unknown) => o,
      parseCreationOptionsFromJSON: (o: unknown) => o,
    }),
  });
  Object.defineProperty(g, "navigator", { configurable: true, value: { credentials: { get: fail, create: fail } } });
  try {
    await body();
  } finally {
    for (const [name, d] of [["PublicKeyCredential", before.credential], ["navigator", before.navigator]] as const) {
      if (d === undefined) {
        delete g[name];
      } else {
        Object.defineProperty(g, name, d);
      }
    }
  }
}

function named(name: string): Error {
  const e = new Error(name);
  e.name = name;
  return e;
}

async function codeOf(run: () => Promise<unknown>): Promise<string> {
  try {
    await run();
    return "completed";
  } catch (e) {
    return e instanceof Failure ? e.code : "other";
  }
}

/** ADR-008: a refused or abandoned save says the passkey was not saved. */
test("adr008_a_passkey_that_was_not_saved_says_so", async () => {
  for (const name of ["NotAllowedError", "AbortError"]) {
    await withBrowserFailing(named(name), async () => {
      eq(await codeOf(() => registration({})), "not_saved", name);
    });
  }
});

/** ADR-008: a cancelled sign-in keeps the cancelled message. */
test("adr008_a_cancelled_sign_in_stays_cancelled", async () => {
  await withBrowserFailing(named("NotAllowedError"), async () => {
    eq(await codeOf(() => assertion({})), "cancelled", "sign-in");
  });
});

/** ADR-008: other browser errors keep their own failure when creating. */
test("adr008_other_creation_errors_keep_their_failure", async () => {
  const cases: readonly (readonly [string, string])[] = [
    ["InvalidStateError", "refused"],
    ["SecurityError", "unsupported"],
    ["TypeError", "malformed"],
  ];
  for (const [name, code] of cases) {
    await withBrowserFailing(named(name), async () => {
      eq(await codeOf(() => registration({})), code, name);
    });
  }
});
