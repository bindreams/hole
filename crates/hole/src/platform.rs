/// Single owner of the macOS dock/menu-bar activation policy. `dock_visible`
/// true → Regular (Dashboard open); false → Accessory (menu-bar only). The
/// bundle's LSUIElement=true is the Accessory default; this drives the runtime
/// transitions and the unbundled/dev fallback.
#[cfg(target_os = "macos")]
fn set_menu_bar_mode(app: &tauri::AppHandle, dock_visible: bool) {
    let policy = if dock_visible {
        tauri::ActivationPolicy::Regular
    } else {
        tauri::ActivationPolicy::Accessory
    };
    if let Err(e) = app.set_activation_policy(policy) {
        tracing::warn!(
            error = &e as &dyn std::error::Error,
            dock_visible,
            "failed to set macOS activation policy"
        );
    }
}

/// What an administrator types to lift the block without the app. The service goes first: `bridge unlock` refuses
/// while it runs. PowerShell does not wait for a plain `hole bridge unlock`, since `hole.exe` is a graphical program.
#[cfg(target_os = "windows")]
pub fn unlock_by_hand() -> String {
    let service = hole_bridge::platform::os::SERVICE_NAME;
    format!(
        "In PowerShell:\nStop-Service -Name {service} -Force\n\
         (Start-Process -Wait -PassThru -FilePath hole -ArgumentList 'bridge', 'unlock').ExitCode\n\n\
         The number it prints is the result. 0 means the block is lifted. Anything else means unlock refused, could not \
         lift the block, or could not save that the kill switch is off: run both lines again."
    )
}

/// What an administrator types to lift the block without the app. The service goes first: `bridge unlock` refuses
/// while it runs. The path is whole because `hole` is not on a Mac's `PATH`.
#[cfg(target_os = "macos")]
pub fn unlock_by_hand() -> String {
    let service = hole_bridge::platform::os::LAUNCHD_LABEL;
    format!(
        "In Terminal:\nsudo launchctl bootout system/{service}\n\
         sudo /Applications/Hole.app/Contents/MacOS/hole bridge unlock\n\n\
         If the first one answers that it could not find the service, it is already stopped: run the next one.\n\
         If the last one answers that a bridge is running, wait a moment and run it again."
    )
}

/// Called during Tauri setup.
pub fn on_setup(_app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "macos")]
    {
        let mtm = objc2::MainThreadMarker::new().expect("contract: Tauri setup runs on the main thread");
        hole::dock_icon::set_dock_icon(mtm);
        set_menu_bar_mode(_app.handle(), false);
    }
    Ok(())
}

/// Show the dock icon (call when the dashboard window opens).
#[cfg(target_os = "macos")]
pub fn show_dock_icon(app: &tauri::AppHandle) {
    set_menu_bar_mode(app, true);
}

/// Hide the dock icon (call when the dashboard window closes).
#[cfg(target_os = "macos")]
pub fn hide_dock_icon(app: &tauri::AppHandle) {
    set_menu_bar_mode(app, false);
}
