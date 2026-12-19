use base64::{engine::general_purpose, prelude::BASE64_STANDARD, Engine as _};
use serde::Deserialize;
use sha2::Digest;
use std::env;

// To debug why a rebuild is requested.
// CARGO_LOG=cargo::core::compiler::fingerprint=info cargo ...

#[derive(Debug, Deserialize)]
#[allow(non_camel_case_types)]
enum CpuOptLevel {
    apple_m1,
    armv8_a,
    none,
    native,
    neon_v8,
    x86_64_legacy, // don't use this it's the oldest and worst. unless you've got a really old CPU, in which case, sorry?
    x86_64_v2,
    x86_64_v3,
}

impl Default for CpuOptLevel {
    fn default() -> Self {
        if cfg!(target_arch = "x86_64") {
            CpuOptLevel::x86_64_v2
        } else if cfg!(target_arch = "aarch64") && cfg!(target_os = "macos") {
            CpuOptLevel::apple_m1
        } else if cfg!(target_arch = "aarch64") && cfg!(target_os = "linux") {
            // Keep native arm64 Linux release builds on the ARMv8.0-A baseline.
            // Dependency C/C++ flags for cross builds are enforced in .cargo/config.toml.
            CpuOptLevel::armv8_a
        /*
        } else if cfg!(target_arch = "aarch64") && cfg!(target_os = "linux") {
            // Disable neon_v8 on linux - this has issues on non-apple hardware and on
            // distro builds.
            CpuOptLevel::neon_v8
        */
        } else {
            CpuOptLevel::none
        }
    }
}

impl std::fmt::Display for CpuOptLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            CpuOptLevel::apple_m1 => write!(f, "apple_m1"),
            CpuOptLevel::armv8_a => write!(f, "armv8_a"),
            CpuOptLevel::none => write!(f, "none"),
            CpuOptLevel::native => write!(f, "native"),
            CpuOptLevel::neon_v8 => write!(f, "neon_v8"),
            CpuOptLevel::x86_64_legacy => write!(f, "x86_64"),
            CpuOptLevel::x86_64_v2 => write!(f, "x86_64_v2"),
            CpuOptLevel::x86_64_v3 => write!(f, "x86_64_v3"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileConfig {
    #[serde(default)]
    cpu_flags: CpuOptLevel,
    server_admin_bind_path: String,
    server_config_path: String,
    server_migration_path: String,
    server_ui_pkg_path: String,
    #[serde(default)]
    server_ui_pkg_path_make_absolute: bool,
    client_config_path: String,
    resolver_config_path: String,
    resolver_unix_shell_path: String,
    resolver_service_account_token_path: String,
}

pub fn apply_profile() {
    println!("cargo:rerun-if-env-changed=KUBIDM_BUILD_PROFILE");
    println!("cargo:rerun-if-env-changed=KUBIDM_BUILD_PROFILE_TOML");

    // transform any requested paths for our server. We do this by reading
    // our profile that we have been provided.
    let profile = env!("KUBIDM_BUILD_PROFILE");
    let contents = env!("KUBIDM_BUILD_PROFILE_TOML");

    let data = general_purpose::STANDARD
        .decode(contents)
        .unwrap_or_else(|_| panic!("Failed to parse profile - {profile} - {contents}"));

    let data_str = String::from_utf8(data)
        .unwrap_or_else(|_| panic!("Failed to read profile data to UTF-8 string - {profile}"));

    let profile_cfg: ProfileConfig = toml::from_str(&data_str)
        .unwrap_or_else(|_| panic!("Failed to parse profile - {profile} - {contents}"));

    // We have to setup for our pkg version to be passed into things correctly
    // now. This relies on the profile build.rs to get the commit rev if present, but
    // we combine it with the local package version
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    println!("cargo:rerun-if-env-changed=KUBIDM_PKG_COMMIT_REV");

    let kubidm_pkg_version = match option_env!("KUBIDM_PKG_COMMIT_REV") {
        Some(commit_rev) => format!("{} {}", env!("CARGO_PKG_VERSION"), commit_rev),
        None => env!("CARGO_PKG_VERSION").to_string(),
    };

    println!("cargo:rustc-env=KUBIDM_PKG_VERSION={kubidm_pkg_version}");

    // KUBIDM_PKG_VERSION_HASH is used for cache busting in the web UI
    let mut kubidm_pkg_version_hash = sha2::Sha256::new();
    kubidm_pkg_version_hash.update(kubidm_pkg_version.as_bytes());
    let kubidm_pkg_version_hash = &BASE64_STANDARD.encode(kubidm_pkg_version_hash.finalize())[..8];
    println!("cargo:rustc-env=KUBIDM_PKG_VERSION_HASH={kubidm_pkg_version_hash}");

    // Kubidm: every pre-release (`-dev` and release candidates such as `-rc.1`) is a
    // development build. Its database carries the development taint, so each start re-runs
    // the current domain migration and the stable release applies the final migrations of
    // the series. Upstream only tags `-dev`, because it publishes no release candidates.
    let version_pre = env!("CARGO_PKG_VERSION_PRE");
    if !version_pre.is_empty() {
        println!("cargo:rustc-env=KUBIDM_PRE_RELEASE=1");
    }

    // For some checks we only want the series (i.e. exclude the patch version).
    let version_major = env!("CARGO_PKG_VERSION_MAJOR");
    let version_minor = env!("CARGO_PKG_VERSION_MINOR");
    println!("cargo:rustc-env=KUBIDM_PKG_SERIES={version_major}.{version_minor}");

    // The CPU level is only reported (KUBIDM_CPU_FLAGS below); codegen flags come from
    // RUSTFLAGS or `.cargo/config.toml`. Do not emit `cargo:rustc-env=RUSTFLAGS=...` here:
    // rustc never reads it, but cargo also sets `rustc-env` variables when it runs a binary
    // through `cargo run` or `cargo test`. The testkit tests build kubidmd and the CLI with
    // nested `cargo build` calls (escargot) that would inherit it, so the developer profile's
    // `-Ctarget-cpu=native` compiled them for the CPU of whichever machine first filled the
    // shared sccache, and a build script linked against those cached crates died with SIGILL
    // on CI runners with an older CPU.
    println!("cargo:rustc-env=KUBIDM_PROFILE_NAME={profile}");
    println!("cargo:rustc-env=KUBIDM_CPU_FLAGS={}", profile_cfg.cpu_flags);
    let server_ui_pkg_path = if profile_cfg.server_ui_pkg_path_make_absolute {
        std::path::absolute(&profile_cfg.server_ui_pkg_path)
            .map(|pkg_path| pkg_path.to_string_lossy().into_owned())
            .unwrap_or_else(|_| {
                panic!("Failed to make server_ui_pkg_path absolute - {profile} - {contents}")
            })
    } else {
        profile_cfg.server_ui_pkg_path
    };

    println!("cargo:rustc-env=KUBIDM_SERVER_UI_PKG_PATH={server_ui_pkg_path}");
    println!(
        "cargo:rustc-env=KUBIDM_SERVER_ADMIN_BIND_PATH={}",
        profile_cfg.server_admin_bind_path
    );
    println!(
        "cargo:rustc-env=KUBIDM_SERVER_CONFIG_PATH={}",
        profile_cfg.server_config_path
    );
    println!(
        "cargo:rustc-env=KUBIDM_SERVER_MIGRATION_PATH={}",
        profile_cfg.server_migration_path
    );
    println!(
        "cargo:rustc-env=KUBIDM_CLIENT_CONFIG_PATH={}",
        profile_cfg.client_config_path
    );
    println!(
        "cargo:rustc-env=KUBIDM_RESOLVER_CONFIG_PATH={}",
        profile_cfg.resolver_config_path
    );
    println!(
        "cargo:rustc-env=KUBIDM_RESOLVER_SERVICE_ACCOUNT_TOKEN_PATH={}",
        profile_cfg.resolver_service_account_token_path
    );
    println!(
        "cargo:rustc-env=KUBIDM_RESOLVER_UNIX_SHELL_PATH={}",
        profile_cfg.resolver_unix_shell_path
    );
}
