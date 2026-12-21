//! Append-only registry regression test.
//!
//! Locks in the guarantee that plugin ops are visible even when the built-in op
//! registry was already materialized *before* the plugin was loaded: `all_ops`
//! and `find_op` must pick up plugin ops appended later in the same process,
//! reaching the op registry again after `load_plugins` must stay idempotent
//! (same library) and collision-safe (same op name from a second path).
//!
//! Kept in its own integration-test binary so the process-global registry is
//! not shared with `plugin_smoke.rs`.
//!
//! Needs `cargo build -p dpa-plugin-demo --locked` first (CI does this before
//! the test step); without the artifact the test is skipped locally with a
//! notice and fails when `CI` is set.

use std::collections::HashMap;
use std::path::PathBuf;

use dpa::{engine, flow, ops, plugin, registry};

fn demo_plugin_artifact() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("DPA_PLUGIN_DEMO_PATH") {
        let path = PathBuf::from(path);
        assert!(
            path.is_file(),
            "DPA_PLUGIN_DEMO_PATH does not point to a file: {}",
            path.display()
        );
        return Some(path);
    }

    let dir = std::env::current_exe()
        .ok()?
        .parent()?
        .parent()?
        .to_path_buf();
    let name = if cfg!(windows) {
        "dpa_plugin_demo.dll"
    } else if cfg!(target_os = "macos") {
        "libdpa_plugin_demo.dylib"
    } else {
        "libdpa_plugin_demo.so"
    };
    let path = dir.join(name);
    path.is_file().then_some(path)
}

fn copy_plugin_to(source: &PathBuf, dir_name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{dir_name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create scratch plugin dir");
    let dest = dir.join(source.file_name().expect("plugin file name"));
    std::fs::copy(source, &dest).expect("copy plugin into scratch dir");
    dir
}

fn rot_flow() -> flow::Flow {
    let mut args = HashMap::new();
    args.insert("n".to_string(), "13".to_string());
    flow::Flow {
        name: Some("rot-late-append".to_string()),
        description: None,
        output: None,
        steps: vec![flow::Step {
            op: "plugin:demo:rot".to_string(),
            args,
        }],
        meta: None,
    }
}

#[test]
fn plugin_ops_append_after_registry_was_touched() {
    let Some(source) = demo_plugin_artifact() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "demo plugin artifact not found; build it with `cargo build -p dpa-plugin-demo` \
             before running the tests"
        );
        eprintln!("skipped: run `cargo build -p dpa-plugin-demo` to exercise late plugin appends");
        return;
    };

    // 1. Force the built-in registry to materialize FIRST, before any plugin is
    //    loaded (previously this froze the registry to built-ins only).
    let before = ops::all_ops();
    assert!(before.len() > 100, "built-in registry must be populated");
    assert!(ops::find_op("dpa:base64:decode").is_some());
    assert!(ops::find_op("plugin:demo:rot").is_none());
    assert!(
        before.iter().all(|o| o.name != "plugin:demo:rot"),
        "demo plugin op must not be present before loading"
    );

    // 2. Load the demo plugin after the registry was initialized.
    let dir = copy_plugin_to(&source, "dpa_plugin_late_append");
    let loaded = plugin::load_plugins(&dir).expect("load the demo plugin");
    assert_eq!(loaded, 2, "expected two ops to be appended");

    // 3. The appended op is visible through both lookup paths.
    let rot = ops::find_op("plugin:demo:rot").expect("late plugin op must resolve by name");
    assert_eq!(rot.name, "plugin:demo:rot");
    let after = ops::all_ops();
    assert_eq!(
        after.len(),
        before.len() + 2,
        "all_ops must grow by exactly two appended ops"
    );
    assert_eq!(
        after.iter().filter(|o| o.name == "plugin:demo:rot").count(),
        1,
        "appended op must appear exactly once"
    );

    // Listing (dpa list / dpa ops) sees the appended op too.
    let listing = registry::list_ops(None, None, Some("plugin:demo:rot"), true)
        .expect("list_ops must succeed");
    assert!(
        listing.contains("plugin:demo:rot"),
        "listing must include the appended op, got: {listing}"
    );

    // 4. The appended op executes through the normal engine path.
    let f = rot_flow();
    let cfg = engine::EngineConfig::default();
    let expect: Vec<u8> = b"HELLO".iter().map(|b| b.wrapping_add(13)).collect();
    let mem = engine::process_bytes(&f, b"HELLO", flow::OutputFormat::Raw, &cfg)
        .expect("in-memory path ok");
    assert_eq!(mem, expect);
    let st = engine::process_bytes_stream(&f, b"HELLO", flow::OutputFormat::Raw, &cfg)
        .expect("streaming path ok");
    assert_eq!(st, expect);

    // 5. Loading the same library again is a no-op (canonical-path dedupe).
    let again = plugin::load_plugins(&dir).expect("second load must not fail");
    assert_eq!(again, 0, "same library must not be appended twice");
    assert_eq!(
        ops::all_ops()
            .iter()
            .filter(|o| o.name == "plugin:demo:rot")
            .count(),
        1,
        "second load must not duplicate the op"
    );

    // 6. A copy of the same library from another path is skipped by op-name
    //    collision (append-only: an already registered op is never replaced).
    let dir2 = copy_plugin_to(&source, "dpa_plugin_late_append_dup");
    let dup = plugin::load_plugins(&dir2).expect("duplicate-name load must not fail");
    assert_eq!(dup, 0, "colliding plugin op must be skipped");
    assert_eq!(
        ops::all_ops()
            .iter()
            .filter(|o| o.name == "plugin:demo:rot")
            .count(),
        1,
        "colliding plugin op must not be added twice"
    );
}
