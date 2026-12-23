/// The complete list of what the window may ask the backend to do. Commands
/// listed here are denied unless `capabilities/main.json` allows them.
const COMMANDS: &[&str] = &[
    "startup",
    "choose_carrier",
    "accept_drop",
    "add_secrets",
    "remove_secret",
    "encode",
    "save_encoded",
    "open_result",
    "reveal",
    "save_recovered",
    "analyze",
    "save_finding",
    "sanitize",
    "clear_session",
    "load_settings",
    "save_settings",
    "list_history",
    "clear_history",
    "vault_status",
    "vault_create",
    "vault_unlock",
    "vault_lock",
    "vault_add",
    "vault_open",
    "vault_password",
    "vault_export",
    "vault_remove",
    "vault_change_password",
    "vault_destroy",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("failed to prepare the Tauri build");
}
