//! C API for embedding UMC Core inside an iOS application.
//!
//! The Rust core is built as a static library and linked into the app. The
//! exported functions create a small Tokio runtime, run one UMC operation and
//! return a JSON string. They block, so the Swift/Objective-C host calls them
//! from a background queue.
//!
//! The embedded JVM itself is provided by `umc_jvm` from the UMC-Mobile-OpenJDK
//! project. `umc-core` is compiled for `target_os = "ios"` and resolves those C
//! symbols when the app is linked.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use umc_api::{MemoryConfig, Resolution};
use umc_sdk::{CreateInstanceRequest, InstallRequest, LaunchRequest, Launcher};

const DEFAULT_USERNAME: &str = "Player";
const MEMORY_MIN_MIB: u32 = 1024;
const MEMORY_MAX_MIB: u32 = 2048;

fn into_c_string(value: String) -> *mut c_char {
    match CString::new(value) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn error_json(message: impl Into<String>) -> String {
    json!({"ok": false, "error": message.into()}).to_string()
}

fn read_arg(pointer: *const c_char, name: &str) -> Result<String, String> {
    if pointer.is_null() {
        return Err(format!("{name} must not be null"));
    }
    // SAFETY: the caller guarantees a NUL-terminated string for this call.
    let value = unsafe { CStr::from_ptr(pointer) };
    value
        .to_str()
        .map(str::to_owned)
        .map_err(|_| format!("{name} is not valid UTF-8"))
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("could not create Tokio runtime: {e}"))
}

/// Points the embedded backend at the bundle's read-only JRE.
fn set_embedded_java_home(java_home: &str) -> Result<(), String> {
    if java_home.is_empty() {
        return Err("java_home must not be empty".into());
    }
    if !PathBuf::from(java_home).join("lib/modules").exists() {
        return Err(format!("{java_home} does not contain lib/modules"));
    }
    // SAFETY: called before the embedded JVM starts, from a background thread.
    unsafe {
        std::env::set_var("UMC_EMBEDDED_JAVA_HOME", java_home);
        std::env::set_var("UMC_JAVA_HOME", java_home);
    }
    Ok(())
}

async fn find_or_create_instance(
    launcher: &Launcher,
    version: &str,
) -> Result<umc_api::InstanceConfig, String> {
    let memory = MemoryConfig {
        minimum_mib: MEMORY_MIN_MIB,
        maximum_mib: MEMORY_MAX_MIB,
    };
    let instances = launcher.instances().await?;
    if let Some(instance) = instances
        .into_iter()
        .find(|instance| instance.minecraft_version == version)
    {
        return Ok(instance);
    }
    launcher
        .create_instance(CreateInstanceRequest {
            name: format!("iOS {version}"),
            minecraft_version: version.to_owned(),
            memory: Some(memory),
        })
        .await
}

async fn install_instance(
    launcher: &Launcher,
    instance: &umc_api::InstanceConfig,
) -> Result<(), String> {
    let handle = launcher
        .install(InstallRequest {
            instance_id: instance.id.clone(),
            timeout_seconds: Some(3600),
        })
        .await?;
    launcher.wait_task(&handle.task_id).await?;
    Ok(())
}

async fn install_impl(
    data_dir: String,
    version: String,
    java_home: String,
) -> Result<Value, String> {
    set_embedded_java_home(&java_home)?;
    let launcher = Launcher::builder()
        .data_dir(&data_dir)
        .build()
        .await
        .map_err(|e| format!("build launcher: {e}"))?;
    let instance = find_or_create_instance(&launcher, &version).await?;
    install_instance(&launcher, &instance).await?;
    Ok(json!({
        "ok": true,
        "version": version,
        "instance_id": instance.id,
        "data_dir": data_dir,
        "java_home": java_home,
    }))
}

async fn install_and_launch_impl(
    data_dir: String,
    version: String,
    username: String,
    java_home: String,
    cache_dir: String,
) -> Result<Value, String> {
    set_embedded_java_home(&java_home)?;
    let launcher = Launcher::builder()
        .data_dir(&data_dir)
        .build()
        .await
        .map_err(|e| format!("build launcher: {e}"))?;
    let instance = find_or_create_instance(&launcher, &version).await?;
    install_instance(&launcher, &instance).await?;

    let username = if username.is_empty() {
        DEFAULT_USERNAME.to_owned()
    } else {
        username
    };
    let process = launcher
        .launch(LaunchRequest {
            instance_id: instance.id.clone(),
            username: username.clone(),
            offline_mode: true,
            account_id: None,
            java_path: None,
            memory: Some(MemoryConfig {
                minimum_mib: MEMORY_MIN_MIB,
                maximum_mib: MEMORY_MAX_MIB,
            }),
            // No UIKit/Metal backend is wired into Minecraft yet; keeping the
            // window small matches the Android software-rasterizer profile.
            resolution: Some(Resolution {
                width: 480,
                height: 270,
            }),
            fullscreen: false,
            extra_jvm_args: vec![
                format!("-Djava.io.tmpdir={cache_dir}"),
                "-Djava.awt.headless=true".to_owned(),
                "-Dorg.lwjgl.util.NoChecks=true".to_owned(),
            ],
            extra_game_args: Vec::new(),
        })
        .await?;

    // The JVM main runs on a detached thread. Give it a moment so a startup
    // failure is reported in the same call; the host can keep polling.
    let mut main_status = umc_core::embedded_status();
    for _ in 0..40 {
        match main_status {
            Some(0) | None => {
                std::thread::sleep(Duration::from_millis(250));
                main_status = umc_core::embedded_status();
            }
            _ => break,
        }
    }

    Ok(json!({
        "ok": true,
        "version": version,
        "instance_id": instance.id,
        "process_id": process.process_id,
        "kind": format!("{:?}", process.kind),
        "username": username,
        "data_dir": data_dir,
        "java_home": java_home,
        "main_status": main_status,
    }))
}

fn catch_json<F>(operation: F) -> *mut c_char
where
    F: FnOnce() -> String,
{
    let text = catch_unwind(AssertUnwindSafe(operation))
        .unwrap_or_else(|_| error_json("UMC Core panicked"));
    into_c_string(text)
}

/// Returns the UMC Core version as a JSON string.
#[unsafe(no_mangle)]
pub extern "C" fn umc_ios_version() -> *mut c_char {
    into_c_string(json!({"ok": true, "version": env!("CARGO_PKG_VERSION")}).to_string())
}

/// Installs a vanilla Minecraft version via the embedded JVM.
#[unsafe(no_mangle)]
pub extern "C" fn umc_ios_install(
    data_dir: *const c_char,
    version: *const c_char,
    java_home: *const c_char,
) -> *mut c_char {
    catch_json(|| {
        let result = (|| -> Result<Value, String> {
            let data_dir = read_arg(data_dir, "data_dir")?;
            let version = read_arg(version, "version")?;
            let java_home = read_arg(java_home, "java_home")?;
            let runtime = runtime()?;
            runtime.block_on(install_impl(data_dir, version, java_home))
        })();
        match result {
            Ok(value) => value.to_string(),
            Err(error) => error_json(error),
        }
    })
}

/// Installs and launches a vanilla Minecraft version with the embedded JVM.
#[unsafe(no_mangle)]
pub extern "C" fn umc_ios_install_and_launch(
    data_dir: *const c_char,
    version: *const c_char,
    username: *const c_char,
    java_home: *const c_char,
    cache_dir: *const c_char,
) -> *mut c_char {
    catch_json(|| {
        let result = (|| -> Result<Value, String> {
            let data_dir = read_arg(data_dir, "data_dir")?;
            let version = read_arg(version, "version")?;
            let username = read_arg(username, "username")?;
            let java_home = read_arg(java_home, "java_home")?;
            let cache_dir = read_arg(cache_dir, "cache_dir")?;
            let runtime = runtime()?;
            runtime.block_on(install_and_launch_impl(
                data_dir, version, username, java_home, cache_dir,
            ))
        })();
        match result {
            Ok(value) => value.to_string(),
            Err(error) => error_json(error),
        }
    })
}

/// -1 not started, 0 running, 1 finished, 2 failed.
#[unsafe(no_mangle)]
pub extern "C" fn umc_ios_embedded_status() -> i32 {
    umc_core::embedded_status().unwrap_or(-1)
}

/// Destroys the embedded JVM, if one exists.
#[unsafe(no_mangle)]
pub extern "C" fn umc_ios_shutdown() {
    umc_core::shutdown_embedded();
}

/// Releases a string returned by this API.
#[unsafe(no_mangle)]
pub extern "C" fn umc_ios_free(value: *mut c_char) {
    if value.is_null() {
        return;
    }
    // SAFETY: the pointer came from CString::into_raw in this module.
    unsafe {
        drop(CString::from_raw(value));
    }
}
