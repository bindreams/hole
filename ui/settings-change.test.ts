// The whole dashboard over a table of command answers: what each control asks of the bridge, and what the controls show
// while and after it answers.

import { beforeEach, describe, expect, it, vi } from "vitest";
import html from "./index.html?raw";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

type Answers = Record<string, (args: never) => unknown>;
let answers: Answers;
const events: Record<string, (event: { payload: unknown }) => unknown> = {};
/** Every `change_settings` payload, in the order they came. */
let sent: unknown[];

vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage = (_: unknown) => {};
  },
  invoke: async (command: string, args?: unknown) => {
    if (command === "change_settings") sent.push((args as { change: unknown }).change);
    if (!(command in answers)) throw new Error(`no answer stated for ${command}`);
    const answer = answers[command](args as never);
    if (command !== "change_settings" && command !== "set_theme" && command !== "stop_proxy") return answer;
    // The call ends once the app has the change. How the change ended comes later.
    const { done } = args as { done: { onmessage: (answer: unknown) => void } };
    void Promise.resolve(answer).then((answer) => done.onmessage(answer));
  },
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: async (event: string, handler: (event: { payload: unknown }) => unknown) => {
    events[event] = handler;
    return () => {};
  },
}));
vi.mock("@tauri-apps/api/app", () => ({ getVersion: async () => "1.2.3" }));
vi.mock("@tauri-apps/plugin-log", () => ({ error: async () => {}, warn: async () => {} }));
vi.mock("overlayscrollbars", () => ({ OverlayScrollbars: vi.fn() }));
vi.mock("flag-icons/css/flag-icons.min.css", () => ({}));
vi.mock("overlayscrollbars/overlayscrollbars.css", () => ({}));

const server = (id: string, name: string) => ({
  id,
  name,
  server: `${id}.example.com`,
  server_port: 8388,
  method: "aes-256-gcm",
  has_password: true,
  plugin: null,
  plugin_opts: null,
  validation: null,
});
const rule = (id: string, address: string, matching: string, action: string) => ({
  id,
  rule: { address, matching, action },
});

function settings(changed: Record<string, unknown> = {}) {
  return {
    servers: [server("a", "Alpha"), server("b", "Beta")],
    selected_server: "a",
    local_port: 4073,
    local_port_http: 4074,
    proxy_server_enabled: true,
    proxy_socks5: true,
    proxy_http: true,
    filters: [rule("r1", "example.com", "exactly", "bypass"), rule("r2", "10.0.0.0/8", "subnet", "block")],
    dns: { enabled: true, servers: ["203.0.113.7"], protocol: "https", allow_insecure_bootstrap: false },
    on_startup: "do_not_connect",
    diagnostic_plugin_tap: false,
    ...changed,
  };
}
const shows = (changed: Record<string, unknown> = {}) => ({
  kind: "read",
  settings: structuredClone(settings(changed)),
  notice: null,
});

const KEPT = { kind: "kept" };
const failed = (text: string, id: number | null = null) => ({ kind: "failed", text, id });

/** The answer to a change, which the test gives when it wants to. */
function held(answered: unknown = KEPT) {
  let answer!: () => void;
  const promise = new Promise<unknown>((resolve) => {
    answer = () => resolve(answered);
  });
  return { promise, answer };
}

/** Runs until no promise can make progress: every answer that is not held is a settled promise. */
const settled = () => new Promise<void>((resolve) => setImmediate(resolve));

async function open() {
  const { initDone } = await import("./main");
  expect(await initDone).toEqual({ ok: true, error: null });
  await settled();
}

const el = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const pressed = (id: string) => el(id).getAttribute("aria-checked");
const cards = () => [...document.querySelectorAll<HTMLElement>(".srv")];
const rows = () => [...document.querySelectorAll<HTMLTableRowElement>("#filter-tbody tr")];
const addresses = () => rows().map((r) => r.querySelector(".filter-addr")?.textContent);
const inRow = (n: number, selector: string) => rows()[n].querySelector<HTMLElement>(selector)!;
const pick = (menu: string, value: string) => el(menu).querySelector<HTMLElement>(`[data-value="${value}"]`)!.click();
const press = (target: Element, key: string) =>
  target.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));

function type(id: string, value: string) {
  const input = el<HTMLInputElement>(id);
  input.focus();
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
}
function enter(id: string, value: string) {
  type(id, value);
  el(id).dispatchEvent(new Event("change", { bubbles: true }));
}
function enterAddress(value: string) {
  const input = document.querySelector<HTMLInputElement>(".inline-input")!;
  input.value = value;
  press(input, "Enter");
}
function choose(n: number, field: string, value: string) {
  inRow(n, `td[data-field="${field}"] .cp`).click();
  document.querySelector<HTMLElement>(`.inline-dropdown-opt[data-value="${value}"]`)!.click();
}
/** Polls the bridge's status, as the dashboard does every 5 s. */
async function pollStatus() {
  const [poll] = vi.mocked(setInterval).mock.calls.find(([f]) => (f as () => void).name === "pollProxyStatus")!;
  (poll as () => void)();
  await settled();
}
/** The status of a running bridge that dropped `invalid`. */
function dropping(...invalid: { rule: unknown; error: string }[]) {
  const { get_proxy_status } = answers as Record<string, () => object>;
  return () => ({ ...get_proxy_status(), state: "connected", invalid_filters: invalid });
}
/** The addresses of the rules that are marked as not applied. */
const marked = () =>
  rows()
    .filter((r) => r.querySelector(".filter-invalid"))
    .map((r) => r.querySelector(".filter-addr")?.textContent);
const pointer = (target: Element, event: string) => target.dispatchEvent(new MouseEvent(event, { bubbles: true }));
/** Runs what was put off to a task of its own. */
const nextTask = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
/** Drags row `n` to `y`, with the rows laid out 20 apart. */
function drag(n: number, y: number) {
  const top = (row: HTMLElement) => [...row.parentElement!.children].indexOf(row) * 20;
  vi.spyOn(HTMLTableRowElement.prototype, "getBoundingClientRect").mockImplementation(function (
    this: HTMLTableRowElement,
  ) {
    return { top: top(this), left: 0, width: 100, height: 20 } as DOMRect;
  });
  inRow(n, ".drag-handle").dispatchEvent(new MouseEvent("pointerdown", { bubbles: true, clientY: top(rows()[n]) }));
  document.dispatchEvent(new MouseEvent("pointermove", { clientY: y }));
  document.dispatchEvent(new MouseEvent("pointerup", { clientY: y }));
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.resetModules();
  vi.stubGlobal("matchMedia", () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
  vi.stubGlobal("setInterval", vi.fn());
  vi.spyOn(console, "error").mockImplementation(() => {});
  document.body.innerHTML = new DOMParser().parseFromString(html, "text/html").body.innerHTML;
  sent = [];
  answers = {
    get_settings: () => shows(),
    change_settings: () => KEPT,
    get_user_config: () => ({ theme: "dark" }),
    set_theme: () => KEPT,
    get_autostart: () => false,
    evaluate_filter: () => ({ action: "proxy", rule_index: null, matched_address: null }),
    get_proxy_status: () => ({
      state: "stopped",
      state_seq: 0,
      uptime_secs: 0,
      error: null,
      bridge_notice: null,
      block_in_force: false,
      released_at: 0,
      own_disconnect: false,
      invalid_filters: [],
      udp_proxy_available: null,
      ipv6_bypass_available: null,
    }),
    get_metrics: () => ({ bytes_in: 0, bytes_out: 0, speed_in_bps: 0, speed_out_bps: 0, uptime_secs: 0 }),
    get_diagnostics: () => ({ app: "ok", bridge: "ok", network: "ok", vpn_server: "unknown", internet: "unknown" }),
    get_public_ip: () => ({ ip: "192.0.2.1", country_code: "XX" }),
    ask_connect: () => null,
  };
});

describe("each control sends its one change", () => {
  const table: [string, () => void, unknown][] = [
    ["local proxy server", () => el("toggle-proxy-server").click(), { set_proxy_server_enabled: false }],
    ["SOCKS5", () => el("toggle-socks5").click(), { set_proxy_socks5: false }],
    ["HTTP", () => el("toggle-http").click(), { set_proxy_http: false }],
    ["SOCKS5 port", () => enter("input-port", "5000"), { set_local_port: 5000 }],
    ["HTTP port", () => enter("input-port-http", "5001"), { set_local_port_http: 5001 }],
    ["on system startup", () => pick("menu-on-startup", "always-connect"), { set_on_startup: "always_connect" }],
    ["DNS forwarder", () => el("toggle-dns-enabled").click(), { set_dns_enabled: false }],
    ["DNS protocol", () => pick("menu-dns-protocol", "plain-udp"), { set_dns_protocol: "plain_udp" }],
    ["resolver", () => pick("menu-dns-provider", "quad9"), { set_dns_servers: ["9.9.9.9", "149.112.112.112"] }],
    ["resolver IPs", () => enter("input-dns-servers", "192.0.2.5 , ::1"), { set_dns_servers: ["192.0.2.5", "::1"] }],
    ["insecure bootstrap", () => el("toggle-dns-insecure").click(), { set_dns_allow_insecure_bootstrap: true }],
    ["a server", () => cards()[1].click(), { select_server: { id: "b" } }],
    [
      "a server's delete button",
      () => cards()[1].querySelector<HTMLElement>(".srv-del")!.click(),
      { delete_server: { id: "b" } },
    ],
    [
      "a new rule",
      () => {
        el("filter-add-btn").click();
        enterAddress("new.example.com");
      },
      {
        add_rule: {
          id: expect.stringMatching(UUID),
          rule: { address: "new.example.com", matching: "wildcard", action: "proxy" },
        },
      },
    ],
    [
      "a rule's address",
      () => {
        inRow(1, ".filter-addr").click();
        enterAddress("other.example.com");
      },
      { set_rule_address: { id: "r1", value: "other.example.com" } },
    ],
    [
      "a rule's matching",
      () => choose(1, "matching", "with_subdomains"),
      { set_rule_matching: { id: "r1", value: "with_subdomains" } },
    ],
    ["a rule's action", () => choose(2, "action", "bypass"), { set_rule_action: { id: "r2", value: "bypass" } }],
    ["a rule dragged up", () => drag(2, 1), { move_rule: { id: "r2", before: "r1" } }],
    ["a rule dragged to the end", () => drag(1, 1000), { move_rule: { id: "r1", before: null } }],
    ["a rule's delete button", () => inRow(1, ".filter-del").click(), { delete_rule: { id: "r1" } }],
  ];

  it.each(table)("%s", async (_name, act, change) => {
    await open();
    act();
    await settled();
    expect(sent).toEqual([change]);
  });
});

describe("what a control shows", () => {
  it("a refused change restores the control and says why", async () => {
    await open();
    answers.change_settings = () => failed("The settings could not be saved.");
    el("toggle-socks5").click();
    expect(pressed("toggle-socks5")).toBe("false");
    await settled();
    expect(pressed("toggle-socks5")).toBe("true");
    expect(document.body.textContent).toContain("The settings could not be saved.");
  });

  it("a refused change brings a deleted server and a deleted rule back", async () => {
    await open();
    answers.change_settings = () => failed("no");
    cards()[0].querySelector<HTMLElement>(".srv-del")!.click();
    inRow(1, ".filter-del").click();
    expect(cards()).toHaveLength(1);
    expect(addresses()).toEqual(["*", "10.0.0.0/8"]);
    await settled();
    expect(cards()).toHaveLength(2);
    expect(addresses()).toEqual(["*", "example.com", "10.0.0.0/8"]);
  });

  it("two quick edits of one field reach the app at once and in order", async () => {
    await open();
    const first = held();
    const second = held();
    answers.change_settings = () => first.promise;
    enter("input-port", "5000");
    answers.change_settings = () => second.promise;
    enter("input-port", "5001");
    // Nothing is answered, and the page could be closed now.
    expect(sent).toEqual([{ set_local_port: 5000 }, { set_local_port: 5001 }]);

    // What the bridge has by then is older than what the field shows.
    answers.get_settings = () => shows({ local_port: 5000 });
    first.answer();
    await settled();
    await events["settings-changed"]({ payload: null });
    expect(el<HTMLInputElement>("input-port").value).toBe("5001");

    answers.get_settings = () => shows({ local_port: 5001 });
    second.answer();
    await settled();
    expect(el<HTMLInputElement>("input-port").value).toBe("5001");
  });

  it("a failure is confirmed to the app once it is on the page, and only if the app waits for that", async () => {
    await open();
    const confirmed: [number, boolean][] = [];
    answers.failure_shown = ({ id }: { id: number }) => {
      confirmed.push([id, document.body.textContent!.includes(`failure ${id}.`)]);
      return null;
    };
    const change = (id: string, answer: () => unknown) => {
      answers.change_settings = answer;
      el(id).click();
    };
    change("toggle-socks5", () => failed("failure 7.", 7));
    change("toggle-http", () => {
      throw { text: "failure 8.", id: 8 };
    });
    change("toggle-dns-enabled", () => failed("The app shows this one too."));
    change("toggle-proxy-server", () => KEPT);
    await settled();
    expect(confirmed.sort()).toEqual([
      [7, true],
      [8, true],
    ]);
  });

  it("a change that the app refuses to take restores the control and says why", async () => {
    await open();
    answers.change_settings = () => {
      throw { text: "The change was not saved.", id: null };
    };
    enter("input-dns-servers", "8.8.8.08");
    await settled();
    expect(el<HTMLInputElement>("input-dns-servers").value).toBe("203.0.113.7");
    expect(el("input-dns-servers").closest(".setting-row")!.hasAttribute("aria-busy")).toBe(false);
    expect(document.body.textContent).toContain("The change was not saved.");
  });

  it("a change that an exit took back restores the control and says nothing", async () => {
    await open();
    answers.change_settings = () => ({ kind: "taken_back" });
    el("toggle-socks5").click();
    expect(pressed("toggle-socks5")).toBe("false");
    await settled();
    expect(pressed("toggle-socks5")).toBe("true");
    expect(document.querySelectorAll(".toast")).toHaveLength(0);
  });

  it("a connect is recorded at the click and waits for the changes before it", async () => {
    await open();
    const change = held();
    const asked: unknown[] = [];
    const started: unknown[] = [];
    answers.change_settings = () => change.promise;
    answers.ask_connect = (args) => {
      asked.push(args);
      return null;
    };
    answers.start_proxy = (args) => {
      started.push(args);
      return "running";
    };
    cards()[1].click();
    el("power-btn").click();
    await settled();
    expect(asked).toEqual([{ attemptId: expect.stringMatching(UUID) }]);
    expect(started).toEqual([]);
    change.answer();
    await settled();
    expect(started).toEqual(asked);
  });

  it("a connect that was cancelled while it waited for a change is not sent", async () => {
    await open();
    const change = held();
    const started = vi.fn(() => "running");
    answers.change_settings = () => change.promise;
    answers.cancel_proxy = () => {
      throw new Error("the bridge does not admit this account");
    };
    answers.start_proxy = started;
    answers.stop_proxy = () => ({ ended: "stopped" });
    cards()[1].click();
    el("power-btn").click();
    el("power-btn").click();
    change.answer();
    await settled();
    expect(started).not.toHaveBeenCalled();
    expect(el("status-word").textContent).toBe("Disconnected");
  });

  it("the row for custom resolvers stays while they are not entered yet", async () => {
    answers.get_settings = () =>
      shows({
        dns: { enabled: true, servers: ["1.1.1.1", "1.0.0.1"], protocol: "https", allow_insecure_bootstrap: false },
      });
    await open();
    expect(el("row-dns-custom").hidden).toBe(true);
    pick("menu-dns-provider", "custom");
    await events["settings-changed"]({ payload: null });
    expect(el("row-dns-custom").hidden).toBe(false);
    expect(sent).toEqual([]);
  });

  it("a control is busy while its change is under way", async () => {
    await open();
    const change = held();
    answers.change_settings = () => change.promise;
    const busy = () =>
      [...document.querySelectorAll('[aria-busy="true"]')].map((e) => {
        const name = e.querySelector(".sname, .filter-addr, .setting-label");
        return name?.textContent;
      });
    choose(1, "action", "block");
    el("toggle-socks5").click();
    cards()[1].click();
    expect(busy()).toEqual(["Beta", "example.com", "SOCKS5"]);
    change.answer();
    await settled();
    expect(busy()).toEqual([]);
  });

  it("the end of a change leaves an open menu alone", async () => {
    await open();
    const change = held();
    answers.change_settings = () => change.promise;
    choose(1, "action", "block");
    inRow(2, 'td[data-field="action"] .cp').click();
    answers.get_settings = () =>
      shows({ filters: [rule("r1", "example.com", "exactly", "block"), rule("r2", "10.0.0.0/8", "subnet", "block")] });
    change.answer();
    await settled();
    expect(inRow(2, ".inline-dropdown.open")).not.toBeNull();
    document.querySelector<HTMLElement>('.inline-dropdown-opt[data-value="bypass"]')!.click();
    await settled();
    expect(sent.at(-1)).toEqual({ set_rule_action: { id: "r2", value: "bypass" } });
  });

  it("settings-changed keeps the focused input", async () => {
    await open();
    type("input-port", "80");
    answers.get_settings = () => shows({ local_port: 5000, local_port_http: 5001 });
    await events["settings-changed"]({ payload: null });
    expect(el<HTMLInputElement>("input-port").value).toBe("80");
    expect(document.activeElement).toBe(el("input-port"));
    expect(el<HTMLInputElement>("input-port-http").value).toBe("5001");
  });

  it.each(["input-port", "input-port-http", "input-dns-servers"])(
    "text typed into %s stays while another window has the focus",
    async (id) => {
      await open();
      type(id, "9.9.9.9, ");
      // The window's blur: the input stays the document's focused element.
      el(id).dispatchEvent(new FocusEvent("blur"));
      await events["settings-changed"]({ payload: null });
      expect(el<HTMLInputElement>(id).value).toBe("9.9.9.9, ");
      expect(document.activeElement).toBe(el(id));
    },
  );

  it("a field that was left as it was shows the setting again", async () => {
    await open();
    type("input-port", "4073");
    answers.get_settings = () => shows({ local_port: 5000 });
    await events["settings-changed"]({ payload: null });
    el("input-port").blur();
    expect(el<HTMLInputElement>("input-port").value).toBe("5000");
  });

  it("the end of a change leaves the server under the pointer in place", async () => {
    await open();
    const card = cards()[1];
    enter("input-port", "5000");
    answers.get_settings = () => shows({ local_port: 5000 });
    await settled();
    expect(card.isConnected).toBe(true);
    card.click();
    await settled();
    expect(sent).toEqual([{ set_local_port: 5000 }, { select_server: { id: "b" } }]);
  });

  it("a click that ends the typing of an address reaches its control", async () => {
    await open();
    inRow(1, ".filter-addr").click();
    document.querySelector<HTMLInputElement>(".inline-input")!.value = "example.org";
    answers.get_settings = () =>
      shows({ filters: [rule("r1", "example.org", "exactly", "bypass"), rule("r2", "10.0.0.0/8", "subnet", "block")] });

    const action = inRow(2, 'td[data-field="action"] .cp');
    pointer(action, "pointerdown");
    action.focus();
    await nextTask();
    await settled();
    expect(sent).toEqual([{ set_rule_address: { id: "r1", value: "example.org" } }]);
    expect(action.isConnected).toBe(true);
    pointer(action, "pointerup");
    action.click();
    await nextTask();
    await settled();

    expect(inRow(2, ".inline-dropdown.open")).not.toBeNull();
    expect(addresses()).toEqual(["*", "example.org", "10.0.0.0/8"]);
  });

  it("rules that changed under a pressed pointer are shown once it is released", async () => {
    await open();
    pointer(el("power-btn"), "pointerdown");
    answers.get_settings = () => shows({ filters: [rule("r2", "10.0.0.0/8", "subnet", "block")] });
    await events["settings-changed"]({ payload: null });
    expect(addresses()).toEqual(["*", "example.com", "10.0.0.0/8"]);
    pointer(el("power-btn"), "pointerup");
    await nextTask();
    expect(addresses()).toEqual(["*", "10.0.0.0/8"]);
  });

  it.each<[string, number, (button: HTMLElement) => void]>([
    ["of the secondary button", 2, () => {}],
    ["that opens a context menu", 0, (button) => pointer(button, "contextmenu")],
    ["that the window loses", 0, () => window.dispatchEvent(new FocusEvent("blur"))],
    ["that is cancelled", 0, (button) => pointer(button, "pointercancel")],
  ])("rules are not held back by a press %s", async (_, button, end) => {
    await open();
    el("power-btn").dispatchEvent(new MouseEvent("pointerdown", { bubbles: true, button }));
    answers.get_settings = () => shows({ filters: [rule("r2", "10.0.0.0/8", "subnet", "block")] });
    await events["settings-changed"]({ payload: null });
    end(el("power-btn"));
    await nextTask();
    expect(addresses()).toEqual(["*", "10.0.0.0/8"]);
  });

  it.each<[string, () => HTMLElement]>([
    ["selects another server", () => cards()[1]],
    ["deletes a server", () => cards()[1].querySelector<HTMLElement>(".srv-del")!],
  ])("a click that %s closes the open menu of a rule", async (_, control) => {
    await open();
    inRow(2, 'td[data-field="action"] .cp').click();
    const target = control();
    target.click();
    // Its handler rebuilt the list, so the document hears of a click on an element that is in it no longer.
    expect(target.isConnected).toBe(false);
    expect(document.querySelector(".inline-dropdown")).toBeNull();
  });

  it("settings-changed keeps an address that is being typed", async () => {
    await open();
    inRow(2, ".filter-addr").click();
    document.querySelector<HTMLInputElement>(".inline-input")!.value = "10.0.0.0/1";
    answers.get_settings = () =>
      shows({
        filters: [
          rule("r0", "first.example", "exactly", "block"),
          rule("r1", "example.com", "exactly", "bypass"),
          rule("r2", "10.0.0.0/8", "subnet", "block"),
        ],
      });
    await events["settings-changed"]({ payload: null });
    const input = document.querySelector<HTMLInputElement>(".inline-input")!;
    expect(rows().indexOf(input.closest("tr")!)).toBe(3);
    expect(input.value).toBe("10.0.0.0/1");
    expect(document.activeElement).toBe(input);
    press(input, "Enter");
    await settled();
    expect(sent).toEqual([{ set_rule_address: { id: "r2", value: "10.0.0.0/1" } }]);
  });

  it("the default rule is shown and never stored", async () => {
    answers.get_settings = () => shows({ filters: [] });
    await open();
    expect(addresses()).toEqual(["*"]);
    expect(rows()[0].querySelector(".filter-lock")).not.toBeNull();
    expect(sent).toEqual([]);
  });
});

describe("rules the bridge could not use", () => {
  const good = rule("r1", "example.com", "exactly", "bypass");
  const bad = rule("r2", "10.0.0.0/99", "subnet", "block");

  it("are marked where they stand here, whatever another account did to the list", async () => {
    answers.get_settings = () => shows({ filters: [good, bad] });
    await open();
    // The other account deleted the first rule, and this dashboard does not show that yet.
    answers.get_proxy_status = dropping({ rule: bad.rule, error: "bad CIDR" });
    await pollStatus();
    expect(marked()).toEqual(["10.0.0.0/99"]);
  });

  it("are not marked once they are another rule", async () => {
    answers.get_settings = () => shows({ filters: [good, bad] });
    await open();
    inRow(2, ".filter-addr").click();
    answers.get_settings = () => shows({ filters: [good, rule("r2", "10.0.0.0/9", "subnet", "block")] });
    enterAddress("10.0.0.0/9");
    await settled();
    // The change is stored, and the session still has the filters from before it.
    answers.get_proxy_status = dropping({ rule: bad.rule, error: "bad CIDR" });
    await pollStatus();
    expect(marked()).toEqual([]);
  });
});

describe("without settings", () => {
  const needSettings = [
    "filter-add-btn",
    "test-input",
    "select-on-startup",
    "toggle-proxy-server",
    "toggle-socks5",
    "toggle-http",
    "input-port",
    "input-port-http",
    "toggle-dns-enabled",
    "select-dns-protocol",
    "select-dns-provider",
    "input-dns-servers",
    "toggle-dns-insecure",
  ];
  const disabled = (ids: string[]) => ids.filter((id) => el<HTMLButtonElement>(id).disabled);

  it("with no settings the controls are disabled and import is not", async () => {
    answers.get_settings = () => ({ kind: "none", notice: "Hole's service isn't answering." });
    await open();
    expect(disabled(needSettings)).toEqual(needSettings);
    expect(disabled(["import-zone", "select-theme", "toggle-start-on-login", "power-btn"])).toEqual([]);
    expect(el("settings-notice").hidden).toBe(false);
    expect(el("settings-notice").textContent).toBe("Hole's service isn't answering.");

    answers.get_settings = () => shows();
    await events["settings-changed"]({ payload: null });
    expect(disabled(needSettings)).toEqual([]);
    expect(el("settings-notice").hidden).toBe(true);
    expect(cards()).toHaveLength(2);
  });

  it("shown settings can come with a notice, which goes with its cause", async () => {
    answers.get_settings = () => ({
      kind: "read",
      settings: settings({ servers: [], filters: [] }),
      notice: "Hole could not use bridge-target.json.",
    });
    await open();
    expect(disabled(needSettings)).toEqual([]);
    expect(el("settings-notice").hidden).toBe(false);
    expect(el("settings-notice").textContent).toBe("Hole could not use bridge-target.json.");

    answers.get_settings = () => shows();
    await events["settings-changed"]({ payload: null });
    expect(el("settings-notice").hidden).toBe(true);
  });

  it("a refused account sees no servers and no rules any more", async () => {
    await open();
    answers.get_settings = () => ({ kind: "none", notice: "Hole requires administrator permissions." });
    await events["settings-changed"]({ payload: null });
    expect(cards()).toHaveLength(0);
    expect(addresses()).toEqual(["*"]);
    expect(disabled(needSettings)).toEqual(needSettings);
  });

  it("says what the bridge's state is now, with the settings missing all along", async () => {
    answers.get_settings = () => ({ kind: "none", notice: "Hole's service isn't answering." });
    await open();
    answers.get_settings = () => ({ kind: "none", notice: "Hole requires administrator permissions." });
    await events["proxy-state-changed"]({
      payload: {
        seq: 1,
        state: "stopped",
        error: null,
        bridge_notice: "No access to the bridge",
        block_in_force: false,
        released_at: 0,
        own_disconnect: false,
      },
    });
    await settled();
    expect(el("settings-notice").textContent).toBe("Hole requires administrator permissions.");
  });

  it("settings that cannot be read are shown as the defaults, and can be changed", async () => {
    answers.get_settings = () => ({
      kind: "defaults",
      settings: settings({ servers: [], filters: [] }),
      notice: "These are the defaults.",
    });
    await open();
    expect(el("settings-notice").textContent).toBe("These are the defaults.");
    el("toggle-socks5").click();
    await settled();
    expect(sent).toEqual([{ set_proxy_socks5: false }]);
  });
});

describe("the theme", () => {
  it("is this account's own setting", async () => {
    const saved: unknown[] = [];
    answers.get_user_config = () => ({ theme: "light" });
    answers.set_theme = ({ theme }: { theme: string }) => {
      saved.push(theme);
      return KEPT;
    };
    await open();
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(el("select-theme").textContent).toBe("Light");
    pick("menu-theme", "dark");
    await settled();
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(saved).toEqual(["dark"]);
    expect(sent).toEqual([]);
  });

  it("stays the one picked while the saved one was still being read", async () => {
    let read = (_: { theme: string }) => {};
    answers.get_user_config = () =>
      new Promise((resolve) => {
        read = resolve;
      });
    const opened = open();
    await settled();
    pick("menu-theme", "light");
    await settled();
    read({ theme: "dark" });
    await opened;
    await settled();
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(el("select-theme").textContent).toBe("Light");
  });

  it("picked last reaches the app at once and stays, whatever became of the one before it", async () => {
    await open();
    const saved: unknown[] = [];
    const [first, second] = [held(failed("no room")), held()];
    const save = (answer: unknown) => (args: { theme: string }) => {
      saved.push(args.theme);
      return answer;
    };
    answers.set_theme = save(first.promise);
    pick("menu-theme", "dark");
    answers.set_theme = save(second.promise);
    pick("menu-theme", "light");
    // Nothing is answered, and the page could be closed now.
    expect(saved).toEqual(["dark", "light"]);
    first.answer();
    await settled();
    expect(document.documentElement.dataset.theme).toBe("light");
    second.answer();
    await settled();
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(el("select-theme").textContent).toBe("Light");
  });

  it("that was stored for a dashboard closed since is shown by the one that is open", async () => {
    await open();
    expect(document.documentElement.dataset.theme).toBe("dark");
    answers.get_user_config = () => ({ theme: "light" });
    await events["theme-changed"]?.({ payload: null });
    await settled();
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(el("select-theme").textContent).toBe("Light");
  });

  it("goes back when an exit took it back", async () => {
    answers.set_theme = () => ({ kind: "taken_back" });
    await open();
    pick("menu-theme", "light");
    await settled();
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.querySelectorAll(".toast")).toHaveLength(0);
  });

  it("goes back when it could not be saved", async () => {
    answers.set_theme = () => failed("Hole could not save this: ui.json could not be saved.");
    await open();
    pick("menu-theme", "light");
    await settled();
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(el("select-theme").textContent).toBe("Dark");
    expect([...document.querySelectorAll(".toast")].map((toast) => toast.textContent)).toEqual([
      expect.stringMatching(/^Hole could not save this: ui\.json could not be saved\./),
    ]);
  });
});
