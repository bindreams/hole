import { beforeEach, describe, expect, it, vi } from "vitest";
import html from "./index.html?raw";
import type { SettingsChange, SystemSettings } from "./types";

// settings.ts captures `window.matchMedia(...)` at import time, but jsdom
// does not implement matchMedia — stub the MediaQueryList surface the theme
// code uses before the dynamic import runs.
vi.stubGlobal(
  "matchMedia",
  (media: string): MediaQueryList =>
    ({
      media,
      matches: false,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    }) as MediaQueryList,
);

const autostart = {
  get: vi.fn<() => Promise<boolean>>(),
  set: vi.fn<(enabled: boolean) => Promise<boolean>>(),
};
vi.mock("./main", () => ({
  getAutostart: () => autostart.get(),
  setAutostart: (enabled: boolean) => autostart.set(enabled),
}));
vi.mock("@tauri-apps/api/core", () => ({ invoke: async () => null }));

const bridge = {
  settings: null as Omit<SystemSettings, "servers" | "selected_server" | "filters"> | null,
  sendChange: vi.fn<(change: SettingsChange, key: string) => Promise<void>>(),
};
vi.mock("./settings-change", () => ({
  get settings() {
    return bridge.settings;
  },
  sendChange: (change: SettingsChange, key: string) => bridge.sendChange(change, key),
  askChange: () => ({ attemptId: "a", recorded: Promise.resolve() }),
  showsSaving: () => {},
}));

const toastMock = vi.fn();
vi.mock("./toast", () => ({ showToast: (...args: unknown[]) => toastMock(...args) }));

function freshSettings(): NonNullable<typeof bridge.settings> {
  return {
    proxy_server_enabled: true,
    proxy_socks5: true,
    proxy_http: false,
    local_port: 4073,
    local_port_http: 4074,
    on_startup: "do_not_connect",
    dns: { enabled: true, servers: ["1.1.1.1"], protocol: "https", allow_insecure_bootstrap: false },
    diagnostic_plugin_tap: false,
  };
}

async function setup() {
  const mod = await import("./settings");
  mod.initSettings();
  mod.renderSettings();
  return mod;
}

beforeEach(() => {
  bridge.sendChange.mockReset();
  bridge.sendChange.mockResolvedValue(undefined);
  autostart.get.mockReset();
  autostart.get.mockResolvedValue(false);
  autostart.set.mockReset();
  autostart.set.mockImplementation((enabled: boolean) => Promise.resolve(enabled));
  toastMock.mockReset();
  bridge.settings = freshSettings();
  document.body.innerHTML = new DOMParser().parseFromString(html, "text/html").body.innerHTML;
  vi.resetModules();
});

describe("settings toggles", () => {
  it("renderSettings syncs .on and aria-checked from the settings (proxy; login is OS-backed)", async () => {
    await setup();
    const proxy = document.getElementById("toggle-proxy-server")!;
    expect(proxy.classList.contains("on")).toBe(true);
    expect(proxy.getAttribute("aria-checked")).toBe("true");
  });

  it("proxy-server toggle drives nested muting", async () => {
    await setup();
    const proxy = document.getElementById("toggle-proxy-server")!;
    const nested = document.getElementById("proxy-nested")!;
    expect(nested.classList.contains("muted")).toBe(false);
    proxy.click();
    expect(bridge.settings!.proxy_server_enabled).toBe(false);
    expect(nested.classList.contains("muted")).toBe(true);
  });

  it("DNS enabled toggle changes the DNS settings and syncs aria-checked", async () => {
    await setup();
    const enabled = document.getElementById("toggle-dns-enabled")!;
    expect(enabled.getAttribute("aria-checked")).toBe("true");
    enabled.click();
    expect(bridge.settings!.dns.enabled).toBe(false);
    expect(enabled.getAttribute("aria-checked")).toBe("false");
    expect(document.getElementById("dns-nested")!.classList.contains("muted")).toBe(true);
  });
});

describe("autostart toggle (OS-backed, #457)", () => {
  it("click drives set_autostart with the flipped target, never a change of the shared settings", async () => {
    await setup();
    const login = document.getElementById("toggle-start-on-login")!;
    login.click(); // set_autostart(true) is called synchronously before the await
    expect(autostart.set).toHaveBeenCalledWith(true);
    expect(bridge.sendChange).not.toHaveBeenCalled();
  });

  it("applyAutostart commits the OS state the backend returns", async () => {
    autostart.set.mockResolvedValue(true);
    const { applyAutostart } = await setup();
    const login = document.getElementById("toggle-start-on-login")!;
    await applyAutostart(true);
    expect(login.classList.contains("on")).toBe(true);
    expect(login.getAttribute("aria-checked")).toBe("true");
  });

  it("applyAutostart reverts the toggle and toasts on failure", async () => {
    autostart.set.mockRejectedValue("Failed to enable Start at Login. See gui.log for details.");
    const { applyAutostart } = await setup();
    const login = document.getElementById("toggle-start-on-login")!;
    await applyAutostart(true);
    expect(login.classList.contains("on")).toBe(false);
    expect(login.getAttribute("aria-checked")).toBe("false");
    expect(toastMock).toHaveBeenCalledWith(expect.stringContaining("Start at Login"), "error");
  });

  it("applyAutostart reverts to the true prior state (not !target) on failure", async () => {
    autostart.set.mockRejectedValue("boom");
    const { applyAutostart } = await setup();
    const login = document.getElementById("toggle-start-on-login")!;
    login.classList.add("on"); // prior state = on
    login.setAttribute("aria-checked", "true");
    await applyAutostart(true); // target == current; an assumed !target would wrongly flip to off
    expect(login.classList.contains("on")).toBe(true);
    expect(login.getAttribute("aria-checked")).toBe("true");
  });

  it("syncAutostartToggle reflects the live OS state", async () => {
    autostart.get.mockResolvedValue(true);
    const { syncAutostartToggle } = await setup();
    const login = document.getElementById("toggle-start-on-login")!;
    await syncAutostartToggle();
    expect(login.classList.contains("on")).toBe(true);
    expect(login.getAttribute("aria-checked")).toBe("true");
  });

  it("syncAutostartToggle renders unchecked when OS state is unreadable", async () => {
    const { syncAutostartToggle } = await setup();
    const login = document.getElementById("toggle-start-on-login")!;
    login.classList.add("on");
    login.setAttribute("aria-checked", "true");
    autostart.get.mockRejectedValue("registry denied");
    await syncAutostartToggle();
    expect(login.classList.contains("on")).toBe(false);
    expect(login.getAttribute("aria-checked")).toBe("false");
  });

  it("re-init does not stack the focus/visibility re-sync listener", async () => {
    await setup(); // init #1 registers the resync handler
    await setup(); // init #2 must REPLACE it, not add a second
    autostart.get.mockClear();
    window.dispatchEvent(new Event("focus"));
    expect(autostart.get).toHaveBeenCalledTimes(1); // not 2
  });
});

function pressOn(el: Element, key: string) {
  el.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
}

describe("settings dropdowns", () => {
  it("trigger click opens the menu, sets aria-expanded, focuses the selected option", async () => {
    await setup();
    const btn = document.getElementById("select-theme")!;
    const menu = document.getElementById("menu-theme")!;
    btn.click();
    expect(menu.classList.contains("open")).toBe(true);
    expect(btn.getAttribute("aria-expanded")).toBe("true");
    expect(document.activeElement).toBe(menu.querySelector('[data-value="dark"]'));
  });

  it("ArrowDown on the closed trigger opens and focuses the selected option", async () => {
    await setup();
    const btn = document.getElementById("select-theme")!;
    const menu = document.getElementById("menu-theme")!;
    pressOn(btn, "ArrowDown");
    expect(menu.classList.contains("open")).toBe(true);
    expect(document.activeElement).toBe(menu.querySelector('[data-value="dark"]'));
  });

  it("arrows move focus between options; Escape closes and refocuses the trigger", async () => {
    await setup();
    const btn = document.getElementById("select-theme")!;
    const menu = document.getElementById("menu-theme")!;
    btn.click();
    pressOn(document.activeElement!, "ArrowDown");
    expect(document.activeElement).toBe(menu.querySelector('[data-value="system"]'));
    pressOn(document.activeElement!, "ArrowUp");
    pressOn(document.activeElement!, "ArrowUp");
    expect(document.activeElement).toBe(menu.querySelector('[data-value="light"]'));
    pressOn(document.activeElement!, "Escape");
    expect(menu.classList.contains("open")).toBe(false);
    expect(btn.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(btn);
  });

  it("option click selects: classes, aria-selected, button text, focus return", async () => {
    await setup();
    const btn = document.getElementById("select-theme")!;
    const menu = document.getElementById("menu-theme")!;
    btn.click();
    (menu.querySelector('[data-value="light"]') as HTMLElement).click();
    expect(document.documentElement.dataset.theme).toBe("light"); // applyTheme onChange ran
    expect(btn.textContent).toBe("Light");
    expect(menu.classList.contains("open")).toBe(false);
    expect(btn.getAttribute("aria-expanded")).toBe("false");
    const light = menu.querySelector('[data-value="light"]')!;
    const dark = menu.querySelector('[data-value="dark"]')!;
    expect(light.classList.contains("selected")).toBe(true);
    expect(light.getAttribute("aria-selected")).toBe("true");
    expect(dark.getAttribute("aria-selected")).toBe("false");
    expect(document.activeElement).toBe(btn);
  });

  it("DNS protocol dropdown goes through the same path and changes the DNS settings", async () => {
    await setup();
    const btn = document.getElementById("select-dns-protocol")!;
    const menu = document.getElementById("menu-dns-protocol")!;
    btn.click();
    expect(document.activeElement).toBe(menu.querySelector('[data-value="https"]'));
    (menu.querySelector('[data-value="plain-udp"]') as HTMLElement).click();
    expect(bridge.settings!.dns.protocol).toBe("plain_udp");
    expect(btn.textContent).toBe("Plain UDP");
    expect(btn.getAttribute("aria-expanded")).toBe("false");
  });

  it("opening one menu closes others and resets their trigger's aria-expanded", async () => {
    await setup();
    const themeBtn = document.getElementById("select-theme")!;
    const themeMenu = document.getElementById("menu-theme")!;
    const startBtn = document.getElementById("select-on-startup")!;
    themeBtn.click();
    startBtn.click();
    expect(themeMenu.classList.contains("open")).toBe(false);
    expect(themeBtn.getAttribute("aria-expanded")).toBe("false");
    expect(document.getElementById("menu-on-startup")!.classList.contains("open")).toBe(true);
  });

  it("outside click closes menus without stealing focus", async () => {
    await setup();
    const btn = document.getElementById("select-theme")!;
    const menu = document.getElementById("menu-theme")!;
    btn.click();
    document.body.click();
    expect(menu.classList.contains("open")).toBe(false);
    expect(btn.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).not.toBe(btn);
  });

  it("renderSettings syncs aria-selected from the settings", async () => {
    bridge.settings!.on_startup = "always_connect";
    await setup();
    const menu = document.getElementById("menu-on-startup")!;
    expect(menu.querySelector('[data-value="always-connect"]')!.getAttribute("aria-selected")).toBe("true");
    expect(menu.querySelector('[data-value="do-not-connect"]')!.getAttribute("aria-selected")).toBe("false");
    expect(document.getElementById("select-on-startup")!.textContent).toBe("Always connect");
  });
});

// Port validation.

function changePort(id: string, value: string) {
  const input = document.getElementById(id) as HTMLInputElement;
  input.value = value;
  input.dispatchEvent(new Event("change"));
}

describe("port input validation", () => {
  it("rejects trailing garbage and reverts the field", async () => {
    const { initSettings } = await import("./settings");
    initSettings();
    changePort("input-port", "8080abc");
    expect(bridge.settings!.local_port).toBe(4073);
    expect((document.getElementById("input-port") as HTMLInputElement).value).toBe("4073");
    expect(bridge.sendChange).not.toHaveBeenCalled();
  });

  it("normalizes accepted input back into the field", async () => {
    const { initSettings } = await import("./settings");
    initSettings();
    changePort("input-port", "0080");
    expect(bridge.settings!.local_port).toBe(80);
    expect((document.getElementById("input-port") as HTMLInputElement).value).toBe("80");
  });

  it("rejects trailing garbage on the HTTP port and reverts", async () => {
    const { initSettings } = await import("./settings");
    initSettings();
    changePort("input-port-http", "9090xy");
    expect(bridge.settings!.local_port_http).toBe(4074);
    expect((document.getElementById("input-port-http") as HTMLInputElement).value).toBe("4074");
    expect(bridge.sendChange).not.toHaveBeenCalled();
  });
});

describe("DNS resolver provider dropdown + custom-IP entry + insecure toggle", () => {
  it("a known provider IP set selects that provider and hides the custom row", async () => {
    bridge.settings = freshSettings();
    bridge.settings!.dns = {
      enabled: true,
      servers: ["8.8.8.8", "8.8.4.4"],
      protocol: "https",
      allow_insecure_bootstrap: false,
    };
    await setup();
    expect(document.getElementById("select-dns-provider")!.textContent).toBe("Google");
    expect((document.getElementById("row-dns-custom") as HTMLElement).hidden).toBe(true);
  });

  it("an unrecognized IP set selects Custom and reveals the typed IPs", async () => {
    bridge.settings = freshSettings();
    bridge.settings!.dns = {
      enabled: true,
      servers: ["203.0.113.7"],
      protocol: "https",
      allow_insecure_bootstrap: false,
    };
    await setup();
    expect(document.getElementById("select-dns-provider")!.textContent).toBe("Custom…");
    expect((document.getElementById("row-dns-custom") as HTMLElement).hidden).toBe(false);
    expect((document.getElementById("input-dns-servers") as HTMLInputElement).value).toBe("203.0.113.7");
  });

  it("picking a provider sends its preset", async () => {
    await setup();
    const opt = document.querySelector('#menu-dns-provider [data-value="quad9"]') as HTMLElement;
    opt.click();
    expect(bridge.settings!.dns.servers).toEqual(["9.9.9.9", "149.112.112.112"]);
    expect((document.getElementById("row-dns-custom") as HTMLElement).hidden).toBe(true);
    expect(bridge.sendChange).toHaveBeenCalled();
  });

  it("picking Custom reveals the input without clobbering servers", async () => {
    await setup();
    const opt = document.querySelector('#menu-dns-provider [data-value="custom"]') as HTMLElement;
    opt.click();
    expect((document.getElementById("row-dns-custom") as HTMLElement).hidden).toBe(false);
    expect(bridge.settings!.dns.servers).toEqual(["1.1.1.1"]);
  });

  it("a valid custom edit parses into the list of addresses", async () => {
    await setup();
    (document.querySelector('#menu-dns-provider [data-value="custom"]') as HTMLElement).click();
    changePort("input-dns-servers", "9.9.9.9 , 1.1.1.1");
    expect(bridge.settings!.dns.servers).toEqual(["9.9.9.9", "1.1.1.1"]);
    expect((document.getElementById("input-dns-servers") as HTMLInputElement).value).toBe("9.9.9.9, 1.1.1.1");
    expect(bridge.sendChange).toHaveBeenCalled();
  });

  it("an empty custom list is rejected and the field reverts", async () => {
    bridge.settings = freshSettings();
    bridge.settings!.dns = {
      enabled: true,
      servers: ["203.0.113.7"],
      protocol: "https",
      allow_insecure_bootstrap: false,
    };
    await setup();
    changePort("input-dns-servers", "   ");
    expect(bridge.settings!.dns.servers).toEqual(["203.0.113.7"]);
    expect((document.getElementById("input-dns-servers") as HTMLInputElement).value).toBe("203.0.113.7");
    expect(bridge.sendChange).not.toHaveBeenCalled();
  });

  it("a malformed custom IP is rejected and the field reverts", async () => {
    bridge.settings = freshSettings();
    bridge.settings!.dns = {
      enabled: true,
      servers: ["203.0.113.7"],
      protocol: "https",
      allow_insecure_bootstrap: false,
    };
    await setup();
    changePort("input-dns-servers", "1.1.1.1, not-an-ip");
    expect(bridge.settings!.dns.servers).toEqual(["203.0.113.7"]);
    expect(bridge.sendChange).not.toHaveBeenCalled();
  });

  it("renders the insecure toggle from the settings and changes them on click", async () => {
    await setup();
    const tog = document.getElementById("toggle-dns-insecure")!;
    expect(tog.getAttribute("aria-checked")).toBe("false");
    tog.click();
    expect(bridge.settings!.dns.allow_insecure_bootstrap).toBe(true);
    expect(tog.getAttribute("aria-checked")).toBe("true");
    expect(bridge.sendChange).toHaveBeenCalled();
  });
});
