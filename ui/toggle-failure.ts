// Pure helper: format the toast message for a `start_proxy`/`stop_proxy` failure.
// Kept pure so the message shape is unit-testable without DOM/Tauri-
// mock plumbing. Surfaces real bridge failures to the user instead of
// only logging to console.

import type { ToastKind } from "./toast";

/// What `start_proxy` rejects with. Must match `crates/hole/src/toggle.rs::ToggleFailure`.
export interface ConnectFailure {
  message: string;
  /// The seq of the newest observation when the app came to know of the failure.
  state_seq: number;
}

/// `null` for a failure that is not `start_proxy`'s answer.
export function connectFailureOf(error: unknown): ConnectFailure | null {
  return typeof error === "object" && error !== null && "state_seq" in error ? (error as ConnectFailure) : null;
}

/// A start_proxy/stop_proxy IPC failure: a [`ConnectFailure`], stop_proxy's
/// string, or what a call that did not get through threw.
export interface ToggleFailure {
  error: unknown;
}

export interface ToastSpec {
  message: string;
  kind: ToastKind;
}

/// Compute the toast message for a `start_proxy`/`stop_proxy` failure. Stringifies
/// non-string rejections defensively.
export function toggleFailureToast(failure: ToggleFailure): ToastSpec {
  return {
    message: connectFailureOf(failure.error)?.message ?? String(failure.error),
    kind: "error",
  };
}
