//! Build-script helpers shared by board firmware crates.
//!
//! Linker configuration is shared per chip family: nRF images share linker scripts around each
//! board's `memory.x`, and ESP images share `defmt.x`, `linkall.x`, and linker error diagnostics.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs};

/// Emit `BUILD_UNIX_EPOCH` for initial wall-clock origin
pub fn emit_build_epoch() {
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    println!("cargo:rustc-env=BUILD_UNIX_EPOCH={epoch}");
}

/// Emit `MESH_VERSION` for the `identify` reply.
/// A release build sets the `MESH_VERSION` env to
/// stamp the published version, otherwise the repo-root workspace version is read so a board never
/// reports a bare 0.0.0.
pub fn emit_version() {
    println!("cargo:rerun-if-env-changed=MESH_VERSION");
    let version = env::var("MESH_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(workspace_version);
    println!("cargo:rustc-env=MESH_VERSION={version}");
}

/// The repo-root `[workspace.package]` version, two directories up from a firmware crate
fn workspace_version() -> String {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set"));
    let root = manifest.join("../../Cargo.toml");
    println!("cargo:rerun-if-changed={}", root.display());
    let text = fs::read_to_string(&root)
        .unwrap_or_else(|e| panic!("reading the repo-root Cargo.toml at {}: {e}", root.display()));
    workspace_version_of(&text).unwrap_or_else(|| panic!("no [workspace.package] version in {}", root.display()))
}

/// Pull `version = "x.y.z"` out of the `[workspace.package]` table, without a TOML dependency
fn workspace_version_of(manifest: &str) -> Option<String> {
    let table = manifest.split("[workspace.package]").nth(1)?;
    for line in table.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            break;
        }
        if let Some(value) = line
            .strip_prefix("version")
            .and_then(|rest| rest.trim_start().strip_prefix('='))
        {
            let inner = value.trim_start().strip_prefix('"')?;
            return Some(inner[..inner.find('"')?].to_string());
        }
    }
    None
}

/// Configure the nRF linker: copy the board `memory.x` into `OUT_DIR` for `link.x` in `cortex-m-rt`,
/// and pass the linker scripts shared by nRF images.
///
/// Cargo runs a build script from its package root, so `memory.x` is read from the calling board crate.
pub fn nrf_linker() {
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR is set for a build script"));
    let memory_x = fs::read("memory.x").expect("the board crate has a memory.x beside its build.rs");
    fs::write(out.join("memory.x"), memory_x).expect("memory.x is writable into OUT_DIR");
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=memory.x");

    nrf_link_scripts();
}

/// The scripts every nRF image links against, for a crate whose bins link a board library that
/// already put its `memory.x` on the search path through [`nrf_linker`].
pub fn nrf_link_scripts() {
    println!("cargo:rustc-link-arg-bins=--nmagic");
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!("cargo:rustc-link-arg-bins=-Tdefmt.x");
}

/// Emit `APP_FLASH_END`, where the board's `memory.x` ends the app: the FLASH region's `ORIGIN +
/// LENGTH`, in decimal for `firmware_common::parse_u32_env`.
/// A board whose store starts at the app's end asserts the two agree,
/// since raising LENGTH links cleanly and runs the app over the store.
/// A `memory.x.orig` beside it is the board's `memory.x` while a bundler reference build links against a widened copy,
/// and it is read in place of `memory.x`.
/// A malformed or missing region fails the build.
pub fn nrf_app_flash_end() {
    let memory_x = fs::read_to_string("memory.x.orig")
        .or_else(|_| fs::read_to_string("memory.x"))
        .expect("the board crate has a memory.x beside its build.rs");
    let flash = memory_x
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("FLASH"))
        .expect("memory.x has no FLASH region");
    let field = |name: &str| -> u32 {
        let rest = flash
            .split_once(name)
            .unwrap_or_else(|| panic!("memory.x FLASH region has no {name}: {flash}"))
            .1;
        let digits: String = rest
            .trim_start()
            .trim_start_matches('=')
            .trim_start()
            .trim_start_matches("0x")
            .chars()
            .take_while(char::is_ascii_hexdigit)
            .collect();
        u32::from_str_radix(&digits, 16)
            .unwrap_or_else(|e| panic!("memory.x FLASH {name} is not hex: {digits:?} ({e})"))
    };
    let end = field("ORIGIN")
        .checked_add(field("LENGTH"))
        .expect("memory.x FLASH region ends past the address space");
    println!("cargo:rustc-env=APP_FLASH_END={end}");
    println!("cargo:rerun-if-changed=memory.x");
}

/// The ESP linker setup.
/// Call `esp_linker` first in `main`: on a linker-error invocation it prints its hint
/// and exits, so later code does not run.
pub fn esp_linker() {
    linker_be_nice();
    println!("cargo:rustc-link-arg=-Tdefmt.x");
    // linkall.x must be the last linker script so it does not conflict with flip-link
    println!("cargo:rustc-link-arg=-Tlinkall.x");
}

/// Link `esp-common/ld/cell-bank2.x` into the ESP32-S3 images of a board crate built with its `cell-time` feature, so
/// the link fails when the CPU0 stack end reaches into dump bank 2.
/// Call it after [`esp_linker`].
pub fn esp_cell_bank2() {
    if env::var_os("CARGO_FEATURE_CELL_TIME").is_none() {
        return;
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../esp-common/ld");
    println!("cargo:rerun-if-changed={}", dir.join("cell-bank2.x").display());
    println!("cargo:rustc-link-search={}", dir.display());
    println!("cargo:rustc-link-arg=-Tcell-bank2.x");
}

/// Registered with the linker as its error-handling script and re-entered as one when a symbol goes
/// missing, with the failure kind and the symbol as argv.
/// Maps the undefined symbols that indicate
/// a missing linker script or feature to a message naming which one is missing.
fn linker_be_nice() {
    let args: Vec<String> = env::args().collect();
    if args.len() > 1 {
        let kind = &args[1];
        let what = &args[2];

        match kind.as_str() {
            "undefined-symbol" => match what.as_str() {
                what if what.starts_with("_defmt_") => {
                    eprintln!();
                    eprintln!(
                        "💡 `defmt` not found - make sure `defmt.x` is added as a linker script and you have included `use defmt_rtt as _;`"
                    );
                    eprintln!();
                }
                "_stack_start" => {
                    eprintln!();
                    eprintln!("💡 Is the linker script `linkall.x` missing?");
                    eprintln!();
                }
                what if what.starts_with("esp_rtos_") => {
                    eprintln!();
                    eprintln!(
                        "💡 `esp-radio` has no scheduler enabled. Make sure you have initialized `esp-rtos` or provided an external scheduler."
                    );
                    eprintln!();
                }
                "embedded_test_linker_file_not_added_to_rustflags" => {
                    eprintln!();
                    eprintln!(
                        "💡 `embedded-test` not found - make sure `embedded-test.x` is added as a linker script for tests"
                    );
                    eprintln!();
                }
                "free"
                | "malloc"
                | "calloc"
                | "get_free_internal_heap_size"
                | "malloc_internal"
                | "realloc_internal"
                | "calloc_internal"
                | "free_internal" => {
                    eprintln!();
                    eprintln!(
                        "💡 Did you forget the `esp-alloc` dependency or didn't enable the `compat` feature on it?"
                    );
                    eprintln!();
                }
                _ => (),
            },
            // we don't have anything helpful for "missing-lib" yet
            _ => {
                std::process::exit(1);
            }
        }

        std::process::exit(0);
    }

    // Xtensa links through GCC, which passes the option on to ld only behind `-Wl,`, while the
    // RISC-V target invokes rust-lld itself and takes it bare.
    let prefix = if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("xtensa") {
        "-Wl,"
    } else {
        ""
    };
    println!(
        "cargo:rustc-link-arg={prefix}--error-handling-script={}",
        env::current_exe().unwrap().display()
    );
}
