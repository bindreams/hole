// Settings section: toggle switches, custom dropdowns, theme switching, local proxy and DNS forwarder.

import { invoke } from "@tauri-apps/api/core";
import { getAutostart, setAutostart } from "./main";
import { menuKeydown } from "./menu-keys";
import { askChange, sendChange, settings, showsSaving } from "./settings-change";
import { showToast } from "./toast";
import type { DnsProtocol, SettingsChange, StartupBehavior, SystemSettings, Theme, UserConfig } from "./types";

// Theme management ====================================================================================================

const systemThemeQuery = window.matchMedia("(prefers-color-scheme: dark)");
let systemThemeListener: (() => void) | null = null;

/**
 * Apply a theme to the document. When `value` is "system", a media-query
 * listener is installed so the theme follows the OS preference live.
 * @param {string} value - "light", "dark", or "system"
 */
function applyTheme(value: string) {
  // Always clean up a previous system-theme listener first.
  if (systemThemeListener) {
    systemThemeQuery.removeEventListener("change", systemThemeListener);
    systemThemeListener = null;
  }

  if (value === "system") {
    const setFromOs = () => {
      document.documentElement.dataset.theme = systemThemeQuery.matches ? "dark" : "light";
    };
    setFromOs();
    systemThemeListener = setFromOs;
    systemThemeQuery.addEventListener("change", systemThemeListener);
  } else {
    document.documentElement.dataset.theme = value;
  }
}

/** The theme that is in the user's settings. */
let savedTheme: Theme = "dark";

function renderTheme(theme: Theme) {
  syncDropdown("select-theme", "menu-theme", theme);
  applyTheme(theme);
}

/// The load and the saves run one after another, so the theme picked last is the one that stays.
let themeQueue: Promise<void> = Promise.resolve();
let themesPicked = 0;

/** Shows the theme from this user's own settings, unless another one is picked meanwhile. */
export function showTheme(): Promise<void> {
  const picked = themesPicked;
  themeQueue = themeQueue.then(async () => {
    try {
      savedTheme = (await invoke<UserConfig>("get_user_config")).theme;
    } catch (err) {
      console.error("get_user_config failed:", err);
      showToast(`Failed to load the theme: ${err}`, "error");
    }
    if (picked === themesPicked) renderTheme(savedTheme);
  });
  return themeQueue;
}

function setTheme(theme: Theme) {
  const { attemptId, recorded } = askChange();
  applyTheme(theme);
  const pick = ++themesPicked;
  themeQueue = themeQueue.then(async () => {
    try {
      await recorded;
      await invoke("set_theme", { attemptId, theme });
      savedTheme = theme;
    } catch (err) {
      console.error("set_theme failed:", err);
      showToast(`${err}`, "error");
    }
    // A theme picked since then is still to be saved.
    if (pick === themesPicked) renderTheme(savedTheme);
  });
}

// Changes =============================================================================================================

/** Shows an edit of the settings and sends it as the change of the control `id`. */
function change(id: string, edit: (s: SystemSettings) => void, sent: SettingsChange) {
  if (!settings) return;
  edit(settings);
  renderSettings();
  void sendChange(sent, id);
}

const sharedControls: (HTMLButtonElement | HTMLInputElement)[] = [];

/** Gives a control of a shared setting its "Saving…", and disables it while there are no settings. */
function shared(id: string) {
  const el = document.getElementById(id) as HTMLButtonElement | HTMLInputElement;
  sharedControls.push(el);
  showsSaving(el.closest<HTMLElement>(".setting-row") ?? el, id);
}

// Proxy muting ========================================================================================================

const proxyNested = document.getElementById("proxy-nested")!;
const dnsNested = document.getElementById("dns-nested")!;

// DNS resolver provider ===============================================================================================

const customRow = document.getElementById("row-dns-custom")!;
const dnsServersInput = document.getElementById("input-dns-servers") as HTMLInputElement;

/** Provider key → resolver IP preset. Mirrors crates/bridge/src/dns/providers.rs. */
const DNS_PROVIDERS: Record<string, string[]> = {
  cloudflare: ["1.1.1.1", "1.0.0.1"],
  google: ["8.8.8.8", "8.8.4.4"],
  quad9: ["9.9.9.9", "149.112.112.112"],
  opendns: ["208.67.222.222", "208.67.220.220"],
  adguard: ["94.140.14.14", "94.140.15.15"],
};

/** Reverse-map a server list to a provider key, or "custom" if it matches none. */
function providerOf(servers: string[]): string {
  const key = [...servers].sort().join(",");
  for (const [name, ips] of Object.entries(DNS_PROVIDERS)) {
    if ([...ips].sort().join(",") === key) return name;
  }
  return "custom";
}

/**
 * Parse a comma/whitespace-separated resolver list into a validated IP array.
 * Returns null if empty or any token is not a valid IPv4/IPv6 literal — the
 * caller reverts the field on null (mirrors the port-input revert pattern).
 * The bridge is the authoritative validator; this is a UX affordance.
 */
function parseResolvers(raw: string): string[] | null {
  const tokens = raw
    .split(/[,\s]+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
  if (tokens.length === 0) return null;
  for (const t of tokens) {
    if (!isIpLiteral(t)) return null;
  }
  return tokens;
}

/** Accept dotted-quad IPv4 or a colon-bearing IPv6 literal (loose; bridge is authoritative). */
function isIpLiteral(s: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (m) return m.slice(1).every((o) => Number(o) <= 255);
  return s.includes(":") && /^[0-9a-fA-F:]+$/.test(s);
}

/// Whether the user asked for the free-form list, which may still hold a preset's addresses.
let customPicked = false;

function wireDnsServersInput() {
  wireInput(
    dnsServersInput,
    parseResolvers,
    (s, servers) => {
      customPicked = false;
      s.dns.servers = servers;
    },
    (set_dns_servers) => ({ set_dns_servers }),
  );
}

// Text inputs =========================================================================================================

/// Inputs whose text is not committed yet. A render leaves them alone.
const beingTyped = new Set<HTMLInputElement>();

/** Wire a text input of a shared setting. Text that `parse` refuses is replaced by the setting again. */
function wireInput<T>(
  input: HTMLInputElement,
  parse: (raw: string) => T | null,
  edit: (s: SystemSettings, value: T) => void,
  sent: (value: T) => SettingsChange,
) {
  shared(input.id);
  input.addEventListener("input", () => beingTyped.add(input));
  input.addEventListener("change", () => {
    beingTyped.delete(input);
    const value = parse(input.value);
    if (value === null) renderSettings();
    else change(input.id, (s) => edit(s, value), sent(value));
  });
  // Text that is back to what it was makes no `change`.
  input.addEventListener("blur", () => {
    // The whole window lost the focus: the user comes back to this text.
    if (document.activeElement === input) return;
    if (beingTyped.delete(input)) renderSettings();
  });
}

function showText(input: HTMLInputElement, text: string) {
  if (!beingTyped.has(input)) input.value = text;
}

// Toggle component ====================================================================================================

/** Apply toggle visual + ARIA state in one place. */
function setToggleState(el: HTMLElement, on: boolean) {
  el.classList.toggle("on", on);
  el.setAttribute("aria-checked", String(on));
}

/** Wire a toggle switch button of a shared setting. */
function wireToggle(id: string, edit: (s: SystemSettings, on: boolean) => void, sent: (on: boolean) => SettingsChange) {
  const el = document.getElementById(id)!;
  shared(id);
  el.addEventListener("click", () => {
    const on = !el.classList.contains("on");
    change(id, (s) => edit(s, on), sent(on));
  });
}

// OS autostart toggle =================================================================================================

const AUTOSTART_TOGGLE_ID = "toggle-start-on-login";

/**
 * Flip the "Start Hole on login" toggle to `target` OS autostart state.
 * The OS is the single source of truth: optimistic flip, `set_autostart` through
 * the same `crate::autostart` seam the tray uses, then commit the state the
 * backend reports; on failure revert and toast the PII-free reason.
 */
export async function applyAutostart(target: boolean): Promise<void> {
  const el = document.getElementById(AUTOSTART_TOGGLE_ID);
  if (!el) return;
  const previous = el.classList.contains("on");
  setToggleState(el, target); // optimistic
  try {
    setToggleState(el, await setAutostart(target));
  } catch (err) {
    setToggleState(el, previous); // revert to the true prior state, not an assumed !target
    showToast(`${err}`, "error");
  }
}

/** Wire the toggle click to flip OS autostart. */
function wireAutostartToggle() {
  const el = document.getElementById(AUTOSTART_TOGGLE_ID)!;
  el.addEventListener("click", () => void applyAutostart(!el.classList.contains("on")));
}

/** Render the toggle from live OS autostart state; unreadable renders unchecked (mirrors the tray). */
export async function syncAutostartToggle(): Promise<void> {
  const el = document.getElementById(AUTOSTART_TOGGLE_ID);
  if (!el) return;
  try {
    setToggleState(el, await getAutostart());
  } catch (err) {
    setToggleState(el, false);
    console.error(`getAutostart failed: ${err}`);
  }
}

// Re-read live OS autostart state when the dashboard gains focus/visibility. The
// handler is stashed on `window` so a repeat initSettings() replaces it instead of
// stacking (prod runs initSettings once per webview; tests share one jsdom).
declare global {
  interface Window {
    __holeAutostartResync?: () => void;
  }
}

function installAutostartResync() {
  if (window.__holeAutostartResync) {
    window.removeEventListener("focus", window.__holeAutostartResync);
    document.removeEventListener("visibilitychange", window.__holeAutostartResync);
  }
  const resync = () => {
    if (document.visibilityState !== "hidden") void syncAutostartToggle();
  };
  window.__holeAutostartResync = resync;
  window.addEventListener("focus", resync);
  document.addEventListener("visibilitychange", resync);
}

// Dropdown component ==================================================================================================

/**
 * Convert a kebab-case data-value from the DOM to the snake_case value of the setting.
 * @param {string} kebab - e.g. "do-not-connect"
 * @returns {string} e.g. "do_not_connect"
 */
function kebabToSnake(kebab: string): string {
  return kebab.replace(/-/g, "_");
}

/**
 * Convert a snake_case value to the kebab-case data-value used in DOM.
 * @param {string} snake - e.g. "do_not_connect"
 * @returns {string} e.g. "do-not-connect"
 */
function snakeToKebab(snake: string): string {
  return snake.replace(/_/g, "-");
}

/**
 * Close every open dropdown menu, syncing its trigger's aria-expanded.
 * The trigger button is the menu's previous sibling inside
 * `.custom-select-wrap`.
 * @param {Element} [except] - Menu to leave open.
 */
function closeAllMenus(except?: Element) {
  for (const m of document.querySelectorAll(".custom-select-menu.open")) {
    if (m === except) continue;
    m.classList.remove("open");
    m.previousElementSibling?.setAttribute("aria-expanded", "false");
  }
}

/**
 * Wire a custom dropdown (trigger button + listbox menu of option buttons).
 * Keyboard: Enter/Space/click toggles; ArrowDown/ArrowUp on the closed
 * trigger opens; arrows/Home/End rove focus in the menu; Enter/Space picks
 * the focused option (native button click); Escape/Tab closes.
 * @param {string} btnId  - Element ID of the `.custom-select-btn` button.
 * @param {string} menuId - Element ID of the `.custom-select-menu` listbox.
 * @param {Function} apply - Takes the picked snake_case value.
 */
function wireDropdown(btnId: string, menuId: string, apply: (value: string) => void) {
  const btn = document.getElementById(btnId)!;
  const menu = document.getElementById(menuId)!;
  const options = [...menu.querySelectorAll<HTMLElement>(".custom-select-opt")];

  const setOpen = (open: boolean) => {
    menu.classList.toggle("open", open);
    btn.setAttribute("aria-expanded", String(open));
  };

  const openAndFocus = () => {
    closeAllMenus(menu);
    setOpen(true);
    (menu.querySelector<HTMLElement>(".custom-select-opt.selected") ?? options[0])?.focus();
  };

  const close = () => {
    setOpen(false);
    btn.focus();
  };

  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (menu.classList.contains("open")) {
      // close() (not bare setOpen): focus may be on a now-hidden option.
      close();
    } else {
      openAndFocus();
    }
  });

  btn.addEventListener("keydown", (e) => {
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !menu.classList.contains("open")) {
      e.preventDefault();
      openAndFocus();
    } else if (e.key === "Escape" && menu.classList.contains("open")) {
      close();
    }
  });

  menu.addEventListener("keydown", (e) => menuKeydown(e, options, close));

  for (const opt of options) {
    opt.addEventListener("click", (e) => {
      e.stopPropagation();

      // Update selected state.
      for (const o of options) {
        o.classList.remove("selected");
        o.setAttribute("aria-selected", "false");
      }
      opt.classList.add("selected");
      opt.setAttribute("aria-selected", "true");

      // Update button text, close, and return focus to the trigger.
      btn.textContent = opt.textContent;
      close();

      apply(kebabToSnake(opt.dataset.value ?? ""));
    });
  }
}

// Port input ==========================================================================================================

const portInput = document.getElementById("input-port") as HTMLInputElement;
const portHttpInput = document.getElementById("input-port-http") as HTMLInputElement;
const rowPortHttp = document.getElementById("row-port-http")!;

/** Strict digits only: parseInt alone would accept "8080abc". */
function parsePort(raw: string): number | null {
  const text = raw.trim();
  const port = /^\d+$/.test(text) ? parseInt(text, 10) : 0;
  return port > 0 && port <= 65535 ? port : null;
}

/**
 * Whether SOCKS5 and HTTP are both enabled and their ports collide. The
 * bridge is the authoritative validator (see
 * `ProxyError::DuplicateListenerPort`) — this is only a UX affordance so
 * the user sees the problem before hitting Start.
 */
function portsCollide(s: SystemSettings): boolean {
  return s.proxy_socks5 && s.proxy_http && s.local_port === s.local_port_http;
}

// Click-outside handler ===============================================================================================

function handleClickOutside() {
  document.addEventListener("click", () => closeAllMenus());
}

// Public API ==========================================================================================================

/**
 * Wire up all settings event listeners. Called once from main.ts.
 */
export function initSettings() {
  // Toggles.
  wireAutostartToggle();
  wireToggle(
    "toggle-proxy-server",
    (s, on) => {
      s.proxy_server_enabled = on;
    },
    (set_proxy_server_enabled) => ({ set_proxy_server_enabled }),
  );
  wireToggle(
    "toggle-socks5",
    (s, on) => {
      s.proxy_socks5 = on;
    },
    (set_proxy_socks5) => ({ set_proxy_socks5 }),
  );
  wireToggle(
    "toggle-http",
    (s, on) => {
      s.proxy_http = on;
    },
    (set_proxy_http) => ({ set_proxy_http }),
  );

  // Dropdowns.
  shared("select-on-startup");
  wireDropdown("select-on-startup", "menu-on-startup", (value) => {
    const set_on_startup = value as StartupBehavior;
    change(
      "select-on-startup",
      (s) => {
        s.on_startup = set_on_startup;
      },
      { set_on_startup },
    );
  });
  wireDropdown("select-theme", "menu-theme", (value) => setTheme(value as Theme));

  // Port inputs.
  wireInput(
    portInput,
    parsePort,
    (s, port) => {
      s.local_port = port;
    },
    (set_local_port) => ({ set_local_port }),
  );
  wireInput(
    portHttpInput,
    parsePort,
    (s, port) => {
      s.local_port_http = port;
    },
    (set_local_port_http) => ({ set_local_port_http }),
  );

  // DNS forwarder controls.
  wireDnsControls();

  // Autostart reflects live OS state — read once, then re-read on focus/visibility
  // so a tray- or System-Settings-side change shows up (user-driven events, not a timer).
  void syncAutostartToggle();
  installAutostartResync();

  // Close dropdowns on click outside.
  handleClickOutside();
}

/** Wire the DNS forwarder controls. */
function wireDnsControls() {
  wireToggle(
    "toggle-dns-enabled",
    (s, on) => {
      s.dns.enabled = on;
    },
    (set_dns_enabled) => ({ set_dns_enabled }),
  );
  wireToggle(
    "toggle-dns-insecure",
    (s, on) => {
      s.dns.allow_insecure_bootstrap = on;
    },
    (set_dns_allow_insecure_bootstrap) => ({ set_dns_allow_insecure_bootstrap }),
  );

  shared("select-dns-protocol");
  wireDropdown("select-dns-protocol", "menu-dns-protocol", (value) => {
    const set_dns_protocol = value as DnsProtocol;
    change(
      "select-dns-protocol",
      (s) => {
        s.dns.protocol = set_dns_protocol;
      },
      { set_dns_protocol },
    );
  });

  // Provider dropdown: a preset key applies its IP set; "custom" reveals the
  // free-form input without clobbering the current servers.
  shared("select-dns-provider");
  wireDropdown("select-dns-provider", "menu-dns-provider", (value) => {
    customPicked = value === "custom";
    if (customPicked) {
      customRow.hidden = false;
      return;
    }
    const set_dns_servers = DNS_PROVIDERS[value];
    change(
      "select-dns-provider",
      (s) => {
        s.dns.servers = [...set_dns_servers];
      },
      { set_dns_servers },
    );
  });

  // Free-form resolver list (validated, revert-on-invalid) — port-input pattern.
  wireDnsServersInput();
}

/**
 * Sync the controls of the shared settings to them. Without settings the controls keep what they show and cannot be
 * used.
 */
export function renderSettings() {
  for (const control of sharedControls) control.disabled = settings === null;
  if (!settings) {
    beingTyped.clear();
    closeAllMenus(document.getElementById("menu-theme")!);
    return;
  }

  // Toggles. (The login toggle is OS-backed — see syncAutostartToggle.)
  setToggleState(document.getElementById("toggle-proxy-server")!, settings.proxy_server_enabled);
  setToggleState(document.getElementById("toggle-socks5")!, settings.proxy_socks5);
  setToggleState(document.getElementById("toggle-http")!, settings.proxy_http);
  proxyNested.classList.toggle("muted", !settings.proxy_server_enabled);

  syncDropdown("select-on-startup", "menu-on-startup", settings.on_startup);

  // Port inputs. The bridge ignores the HTTP port while HTTP is off, so its row is not shown then.
  showText(portInput, String(settings.local_port));
  showText(portHttpInput, String(settings.local_port_http));
  rowPortHttp.hidden = !settings.proxy_http;
  portInput.classList.toggle("invalid", portsCollide(settings));
  portHttpInput.classList.toggle("invalid", portsCollide(settings));

  // DNS forwarder.
  const { dns } = settings;
  setToggleState(document.getElementById("toggle-dns-enabled")!, dns.enabled);
  setToggleState(document.getElementById("toggle-dns-insecure")!, dns.allow_insecure_bootstrap);
  dnsNested.classList.toggle("muted", !dns.enabled);
  syncDropdown("select-dns-protocol", "menu-dns-protocol", dns.protocol);
  const provider = customPicked ? "custom" : providerOf(dns.servers);
  syncDropdown("select-dns-provider", "menu-dns-provider", provider);
  showText(dnsServersInput, dns.servers.join(", "));
  customRow.hidden = provider !== "custom";
}

/**
 * Sync a dropdown's button text and selected option to match a value.
 * @param {string} btnId     - Element ID of `.custom-select-btn`.
 * @param {string} menuId    - Element ID of `.custom-select-menu`.
 * @param {string} value     - Current value (snake_case).
 */
function syncDropdown(btnId: string, menuId: string, value: string) {
  const btn = document.getElementById(btnId)!;
  const menu = document.getElementById(menuId)!;
  const dataVal = snakeToKebab(value);

  for (const opt of menu.querySelectorAll<HTMLElement>(".custom-select-opt")) {
    const selected = opt.dataset.value === dataVal;
    opt.classList.toggle("selected", selected);
    opt.setAttribute("aria-selected", String(selected));
    if (selected && btn.textContent !== opt.textContent) btn.textContent = opt.textContent;
  }
}
