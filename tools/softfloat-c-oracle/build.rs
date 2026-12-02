use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=SOFTFLOAT_C_DIR");
    println!("cargo:rerun-if-env-changed=SOFTFLOAT_LIB_PATH");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-changed=csrc/oracle_bridge.c");

    let sf_dir = PathBuf::from(env::var("SOFTFLOAT_C_DIR").expect(
        "SOFTFLOAT_C_DIR must point to a built checkout of BSD-3 AntelopeIO/berkeley-softfloat-3 (8086-SSE)",
    ));
    let include_dir = sf_dir.join("source").join("include");
    assert!(
        include_dir.join("softfloat.h").is_file(),
        "softfloat.h not found under {}",
        include_dir.display()
    );

    let sf_lib = match env::var("SOFTFLOAT_LIB_PATH") {
        Ok(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => sf_dir
            .join("build")
            .join("Linux-x86_64-GCC")
            .join("softfloat.a"),
    };
    assert!(
        sf_lib.is_file(),
        "softfloat.a not found at {} (build berkeley-softfloat-3 with SPECIALIZE_TYPE=8086-SSE first)",
        sf_lib.display()
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by cargo"));
    let obj_path = out_dir.join("oracle_bridge.o");
    let lib_path = out_dir.join("liboracle_bridge.a");
    let sf_copy = out_dir.join("libberkeley_softfloat.a");
    std::fs::copy(&sf_lib, &sf_copy).expect("copy softfloat.a into OUT_DIR");

    let cc = env::var("CC").unwrap_or_else(|_| "gcc".to_owned());
    let status = Command::new(&cc)
        .args([
            "-O2",
            "-std=gnu11",
            "-DSOFTFLOAT_FAST_INT64",
            "-Wall",
            "-Wextra",
            "-c",
        ])
        .arg(format!("-I{}", include_dir.display()))
        .arg("csrc/oracle_bridge.c")
        .arg("-o")
        .arg(&obj_path)
        .status()
        .expect("failed to invoke C compiler for oracle_bridge.c");
    assert!(status.success(), "C compilation of oracle_bridge.c failed");

    let ar = env::var("AR").unwrap_or_else(|_| "ar".to_owned());
    let status = Command::new(&ar)
        .args(["crs"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to invoke ar for liboracle_bridge.a");
    assert!(status.success(), "archiving liboracle_bridge.a failed");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=oracle_bridge");
    println!("cargo:rustc-link-lib=static=berkeley_softfloat");
}
