fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "load_profiles",
            "save_profiles",
            "discover",
            "start_login",
            "finish_login",
            "cancel_login",
            "start_core",
            "stop_core",
            "status",
        ]),
    ))
    .expect("build desktop manifest");
}
