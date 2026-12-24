// R-SB-06 as amended by ADR-040: a draft needs an account, so the public
// call page sends a person to sign-in or registration with `?next=`
// naming the call. The email step keeps that path, and the page of the
// emailed link lands on it. Links between the auth pages carry it on.
// Every value is synthetic.

import { PATHS, publicLinks } from "../src/auth/layout.js";
import { ACCOUNT_PATH, HOME_PATH } from "../src/auth/next.js";
import { RETURN_KEY, keepReturn, takeReturn, withReturn } from "../src/auth/emailreturn.js";
import { mount as mountLogin } from "../src/auth/pages/login.js";
import { mount as mountMagic } from "../src/auth/pages/magic.js";
import { mount as mountSignup } from "../src/auth/pages/signup.js";
import { asFake, fakeDocument, freshDom } from "./support/fakedom.js";
import { assert, eq, test } from "./support/harness.js";

/** Runs `body` with a fresh in-memory local storage, then restores it. */
function withStorage(body: (store: Map<string, string>) => void): void {
  const store = new Map<string, string>();
  const fake = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
    removeItem: (k: string) => {
      store.delete(k);
    },
  };
  const g = globalThis as unknown as Record<string, unknown>;
  const saved = g["localStorage"];
  g["localStorage"] = fake;
  try {
    body(store);
  } finally {
    g["localStorage"] = saved;
  }
}

test("r_sb_06_signup_returns_to_the_named_page", () => {
  withStorage((store) => {
    keepReturn("?next=%2Fapp%2Fcalls%2F3");
    eq(store.get(RETURN_KEY), "/app/calls/3", "the email step keeps the call");
    eq(takeReturn(HOME_PATH), "/app/calls/3", "the registration step lands on the call");
    eq(store.has(RETURN_KEY), false, "the kept path is read once");
    eq(takeReturn(HOME_PATH), HOME_PATH, "a second registration lands home");
  });
});

test("r_sb_06_signup_without_next_lands_home_and_forgets_an_older_path", () => {
  withStorage((store) => {
    store.set(RETURN_KEY, "/app/calls/9");
    keepReturn("");
    eq(store.has(RETURN_KEY), false, "a visit with no next forgets the older path");
    eq(takeReturn(HOME_PATH), HOME_PATH, "it lands home");
  });
});

test("r_sb_06_signup_refuses_a_return_outside_the_app_pages", () => {
  for (const q of [
    "?next=https%3A%2F%2Fevil.example%2Fapp%2F",
    "?next=%2F%2Fevil.example%2Fapp%2F",
    "?next=%2Fauth%2Faccount",
    "?next=%2Fapp%2F..%2Fauth",
    "?next=%2Fapp%2Fcalls%2F3%3Fx%3D1",
  ]) {
    withStorage((store) => {
      keepReturn(q);
      eq(store.has(RETURN_KEY), false, `${q} is not kept`);
      eq(takeReturn(HOME_PATH), HOME_PATH, `${q} lands home`);
    });
  }
});

test("r_sb_06_signup_refuses_a_tampered_kept_path", () => {
  withStorage((store) => {
    store.set(RETURN_KEY, "https://evil.example/app/");
    eq(takeReturn(HOME_PATH), HOME_PATH, "a stored foreign origin lands home");
    eq(store.has(RETURN_KEY), false, "and is removed");
  });
});

test("r_sb_06_signup_on_a_cell_without_app_pages_lands_on_the_account", () => {
  withStorage(() => {
    keepReturn("?next=%2Fapp%2Fcalls%2F3");
    eq(takeReturn(ACCOUNT_PATH), ACCOUNT_PATH, "the M3 cell landing wins");
  });
});

test("r_sb_06_email_link_sign_in_returns_to_the_call", () => {
  withStorage(() => {
    // The login page at /auth/login?next=... sends the email link.
    keepReturn("?next=%2Fapp%2Fcalls%2F3");
    // The link opens /auth/magic#<token> with no query, in the same browser.
    eq(takeReturn(HOME_PATH), "/app/calls/3", "the magic page lands on the call");
  });
});

test("r_sb_06_start_again_keeps_the_call", () => {
  withStorage(() => {
    const search = "?next=%2Fapp%2Fcalls%2F3";
    keepReturn(search);
    // "Wrong address? Start again" reopens the signup page with the path.
    const again = withReturn("/auth/signup", search);
    eq(again, "/auth/signup?next=%2Fapp%2Fcalls%2F3", "the retry link carries the path");
    keepReturn(again.slice(again.indexOf("?")));
    eq(takeReturn(HOME_PATH), "/app/calls/3", "the second email step still lands on the call");
  });
});

test("r_sb_06_links_between_auth_pages_carry_only_a_return_path", () => {
  eq(withReturn("/auth/signup", ""), "/auth/signup", "no next, plain link");
  eq(withReturn("/auth/signup", "?next=%2Fapp%2F"), "/auth/signup", "home is not carried");
  eq(withReturn("/auth/signup", "?next=https%3A%2F%2Fevil.example%2Fapp%2F"), "/auth/signup", "a foreign origin is dropped");
  eq(withReturn("/auth/signup", "?next=%2Fapp%2Fcalls%2F3&x=1"), "/auth/signup?next=%2Fapp%2Fcalls%2F3", "other members are dropped");
});

test("r_sb_06_header_links_carry_the_return_path", () => {
  const hrefs = (search: string) => new Map(publicLinks(search).map(([, path, href]) => [path, href]));
  const carried = hrefs("?next=%2Fapp%2Fcalls%2F3");
  eq(carried.get(PATHS.login), "/auth/login?next=%2Fapp%2Fcalls%2F3", "sign-in keeps the call");
  eq(carried.get(PATHS.signup), "/auth/signup?next=%2Fapp%2Fcalls%2F3", "sign-up keeps the call");
  eq(carried.get("/app/calls"), "/app/calls", "the calls link carries nothing");
  const plain = hrefs("?next=https%3A%2F%2Fevil.example%2Fapp%2F");
  eq(plain.get(PATHS.login), PATHS.login, "a foreign next is not carried");
  eq(plain.get(PATHS.signup), PATHS.signup, "a foreign next is not carried");
});

test("r_sb_06_failed_write_forgets_an_older_path", () => {
  withStorage((store) => {
    store.set(RETURN_KEY, "/app/calls/9");
    const g = globalThis as unknown as { localStorage: { setItem: (k: string, v: string) => void } };
    g.localStorage.setItem = () => {
      throw new Error("QuotaExceededError");
    };
    keepReturn("?next=%2Fapp%2Fcalls%2F3");
    eq(store.has(RETURN_KEY), false, "the older path is removed");
    eq(takeReturn(HOME_PATH), HOME_PATH, "it lands home, not on call 9");
  });
});

/** The pages the flows below open, by path. */
const PAGES: Readonly<Record<string, () => void>> = {
  [PATHS.login]: mountLogin,
  [PATHS.signup]: mountSignup,
  [PATHS.magic]: mountMagic,
};

/** One browser on the auth pages: every POST succeeds, and the account holds a passkey. */
interface Browser {
  /** Opens a path of this origin, as a followed link does. */
  open(href: string): void;
  /** The href the rendered top bar gives the link to `path`. */
  header(path: string): string;
  /** Types an address into the field `input` and submits `form`. */
  submitEmail(form: string, input: string): Promise<void>;
  /** Presses the button `id`. */
  press(id: string): Promise<void>;
  /** Every path the pages opened by script. */
  readonly landed: string[];
}

/** Lets the started page work finish: with no real I/O it is all microtasks. */
const settled = (): Promise<void> => new Promise((done) => setTimeout(done, 0));

async function withBrowser(body: (b: Browser) => Promise<void>): Promise<void> {
  const g = globalThis as unknown as Record<string, unknown>;
  const names = ["localStorage", "location", "history", "fetch"];
  const saved = names.map((n) => Object.getOwnPropertyDescriptor(globalThis, n));
  const set = (n: string, value: unknown) =>
    Object.defineProperty(g, n, { value, configurable: true, writable: true });
  const doc = fakeDocument as unknown as Record<string, unknown>;
  const store = new Map<string, string>();
  const landed: string[] = [];
  const byId = (id: string) => asFake(fakeDocument.getElementById(id));
  freshDom();
  set("localStorage", {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  });
  set("history", {
    replaceState: (_state: unknown, _title: string, to: string) => {
      const u = new URL(to, "https://cell-a.e2e.invalid");
      Object.assign(g["location"] as object, { pathname: u.pathname, search: u.search, hash: u.hash });
    },
  });
  set("fetch", async (path: string) => ({
    status: path === "/brand/funding" ? 404 : 200,
    headers: { get: () => "application/json" },
    json: async () => (path === "/auth/devices" ? { devices: [{}] } : {}),
  }));
  // The frame looks elements up by tag only: `main`, the header and a meta.
  doc["querySelector"] = (selector: string) =>
    fakeDocument.documentElement.getElementsByTagName(/^[a-z0-9]+/.exec(selector)?.[0] ?? "")[0] ?? null;
  try {
    await body({
      landed,
      open(href) {
        const u = new URL(href, "https://cell-a.e2e.invalid");
        freshDom();
        set("location", {
          pathname: u.pathname,
          search: u.search,
          hash: u.hash,
          replace: (to: string) => void landed.push(to),
        });
        const page = PAGES[u.pathname];
        assert(page !== undefined, `${u.pathname} is a page of the flow`);
        page();
      },
      header(path) {
        const bar = fakeDocument.body.getElementsByTagName("header")[0];
        const link = asFake(bar).getElementsByTagName("a").find((a) => a.getAttribute("href")?.split("?")[0] === path);
        return asFake(link).getAttribute("href") ?? "";
      },
      async submitEmail(form, input) {
        const field = byId(input);
        field.value = "applicant@example.invalid";
        Object.assign(field, { validity: { valid: true, valueMissing: false } });
        byId(form).dispatchEvent(new Event("submit", { cancelable: true }));
        await settled();
      },
      async press(id) {
        byId(id).click();
        await settled();
      },
    });
  } finally {
    delete doc["querySelector"];
    freshDom();
    names.forEach((n, i) => {
      const old = saved[i];
      if (old === undefined) {
        delete g[n];
      } else {
        Object.defineProperty(globalThis, n, old);
      }
    });
  }
}

const TOKEN = "ab".repeat(32);

test("r_sb_06_header_sign_in_from_signup_lands_on_the_call", async () => {
  await withBrowser(async (b) => {
    b.open("/auth/signup?next=%2Fapp%2Fcalls%2F3");
    b.open(b.header(PATHS.login));
    await b.submitEmail("magic-form", "magic-email");
    b.open(`/auth/magic#${TOKEN}`);
    await b.press("magic-confirm");
    eq(b.landed, ["/app/calls/3"], "the email link opens the call");
  });
});

test("r_sb_06_header_signup_from_sign_in_lands_on_the_call", async () => {
  await withBrowser(async (b) => {
    b.open("/auth/login?next=%2Fapp%2Fcalls%2F3");
    b.open(b.header(PATHS.signup));
    await b.submitEmail("signup-form", "signup-email");
    b.open(`/auth/signup#${TOKEN}`);
    await b.press("signup-finish");
    eq(b.landed, ["/app/calls/3"], "the finished registration opens the call");
  });
});

test("r_sb_06_header_sign_in_from_an_emailed_page_lands_on_the_call", async () => {
  for (const emailed of [PATHS.signup, PATHS.magic]) {
    await withBrowser(async (b) => {
      b.open("/auth/signup?next=%2Fapp%2Fcalls%2F3");
      await b.submitEmail("signup-form", "signup-email");
      b.open(`${emailed}#${TOKEN}`);
      b.open(b.header(PATHS.login));
      await b.submitEmail("magic-form", "magic-email");
      b.open(`/auth/magic#${TOKEN}`);
      await b.press("magic-confirm");
      eq(b.landed, ["/app/calls/3"], `sign-in from ${emailed} opens the call`);
    });
  }
});
