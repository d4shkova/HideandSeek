// Without this a console window opens behind the app on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod session;
mod store;
mod vault;

use std::path::PathBuf;
use std::sync::Mutex;

use session::Session;
use store::Store;
use tauri::ipc::Invoke;
use tauri::{DragDropEvent, Emitter, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};

fn main() {
    #[cfg(target_os = "linux")]
    avoid_blank_window_on_nvidia();

    // Supports "Open with HideandSeek" from a file manager.
    let session = Session {
        startup_file: std::env::args_os().nth(1).map(PathBuf::from),
        ..Session::default()
    };

    let handler: Box<dyn Fn(Invoke<tauri::Wry>) -> bool + Send + Sync> =
        Box::new(tauri::generate_handler![
            commands::startup,
            commands::choose_carrier,
            commands::accept_drop,
            commands::add_secrets,
            commands::remove_secret,
            commands::encode,
            commands::save_encoded,
            commands::open_result,
            commands::reveal,
            commands::save_recovered,
            commands::analyze,
            commands::save_finding,
            commands::sanitize,
            commands::clear_session,
            commands::load_settings,
            commands::save_settings,
            commands::list_history,
            commands::clear_history,
            commands::account_status,
            commands::account_create,
            commands::sign_in,
            commands::sign_out,
            commands::change_password,
            commands::delete_account,
            commands::vault_status,
            commands::vault_add,
            commands::vault_open,
            commands::vault_password,
            commands::vault_export,
            commands::vault_remove,
        ]);

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Mutex::new(session))
        .invoke_handler(move |invoke| {
            // Nothing but signing in works while the app is locked.
            let locked = {
                let store = invoke.message.webview_ref().state::<Mutex<Store>>();
                let locked = session::lock(&store).account.is_none();
                locked
            };
            if locked && !commands::WHILE_LOCKED.contains(&invoke.message.command()) {
                invoke.resolver.reject("Sign in first");
                return true;
            }
            handler(invoke)
        })
        .on_window_event(|window, event| {
            let WindowEvent::DragDrop(event) = event else {
                return;
            };
            match event {
                DragDropEvent::Enter { .. } => {
                    let _ = window.emit("drag", true);
                }
                DragDropEvent::Leave => {
                    let _ = window.emit("drag", false);
                }
                DragDropEvent::Drop { paths, position } => {
                    let state = window.state::<Mutex<Session>>();
                    session::lock(&state).dropped = paths.clone();
                    // Tell the page only where the files landed, not what they are.
                    let at = position.to_logical::<f64>(window.scale_factor().unwrap_or(1.0));
                    let _ = window.emit("drag", false);
                    let _ = window.emit("dropped", (at.x, at.y));
                }
                _ => {}
            }
        })
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            app.manage(Mutex::new(Store::load(dir)));
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title("HideandSeek")
                .inner_size(1360.0, 910.0)
                .min_inner_size(1040.0, 660.0)
                .background_color(tauri::window::Color(3, 7, 18, 255))
                .incognito(true) // keep nothing on disk
                .on_navigation(|url| {
                    url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost")
                })
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("could not start HideandSeek");
}

/// WebKitGTK's DMABUF renderer shows an empty window with NVIDIA's own driver.
#[cfg(target_os = "linux")]
fn avoid_blank_window_on_nvidia() {
    const VAR: &str = "WEBKIT_DISABLE_DMABUF_RENDERER";
    if std::path::Path::new("/proc/driver/nvidia/version").exists()
        && std::env::var_os(VAR).is_none()
    {
        std::env::set_var(VAR, "1");
    }
}
