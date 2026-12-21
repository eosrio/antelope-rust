use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn emit_rerun_recursive(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            emit_rerun_recursive(&path);
        } else {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn verify_gnu_assembler(compiler: &cc::Tool, out_dir: &Path) {
    let probe_obj = out_dir.join("gnu_as_probe.o");
    let mut cmd = Command::new(compiler.path());
    cmd.args(["-Wa,--version", "-x", "assembler", "-c", "-", "-o"])
        .arg(&probe_obj)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().unwrap_or_else(|e| {
        panic!(
            "antelope-mldsa-native: failed invoking assembler probe via {}: {e}",
            compiler.path().display()
        )
    });
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"");
    }
    let output = child
        .wait_with_output()
        .expect("antelope-mldsa-native: failed waiting for assembler probe");
    let _ = fs::remove_file(&probe_obj);

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success() && combined.contains("GNU assembler"),
        "antelope-mldsa-native requires GNU `gcc` + GNU `as`.\n\
         Compiler: {}\nExit status: {}\nProbe output:\n{combined}",
        compiler.path().display(),
        output.status
    );
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(antelope_mldsa_native_enabled)");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=ANTELOPE_MLDSA_WERROR");

    let native_feature = env::var_os("CARGO_FEATURE_NATIVE").is_some();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    // Active ONLY when the `native` feature is enabled on Linux x86-64 (non-MSVC).
    // All other builds compile as a zero-C stub without probing gcc/as or invoking a C compiler.
    if !(native_feature && target_os == "linux" && target_arch == "x86_64" && target_env != "msvc")
    {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let csrc_dir = manifest_dir.join("csrc");
    let vendor_mldsa_dir = manifest_dir
        .join("vendor")
        .join("mldsa-native")
        .join("mldsa");

    emit_rerun_recursive(&csrc_dir);
    emit_rerun_recursive(&vendor_mldsa_dir);

    let probe_compiler = cc::Build::new().get_compiler();
    assert!(
        probe_compiler.is_like_gnu() && !probe_compiler.is_like_clang(),
        "antelope-mldsa-native Stage 1 requires Linux GNU `gcc` + GNU `as` (refusing Clang and non-GNU toolchains; detected compiler: {})",
        probe_compiler.path().display()
    );
    verify_gnu_assembler(&probe_compiler, &out_dir);

    // 1. Compile the monolithic verify-only C unit strictly for baseline x86-64 (SSE2 only,
    // 0-%ymm, no post-baseline ISA extensions) so pre-AVX2 CPUs never hit SIGILL in C code.
    let mut c_build = cc::Build::new();
    c_build
        .file(csrc_dir.join("mldsa_verify_all.c"))
        .include(&csrc_dir)
        .include(&vendor_mldsa_dir)
        .define("MLD_CONFIG_FILE", Some("\"antelope_mldsa_config.h\""))
        .define("MLD_SYS_X86_64_AVX2", None)
        .opt_level(3)
        .flag("-std=c99")
        .flag("-march=x86-64")
        .flag("-mtune=generic")
        .flag("-mno-avx")
        .flag("-mno-avx2")
        .flag("-mno-avx512f")
        .flag("-fvisibility=hidden")
        .flag("-Wall")
        .flag("-Wextra")
        .flag("-Wno-unused-function");
    if env::var_os("ANTELOPE_MLDSA_WERROR").is_some() {
        c_build.flag("-Werror");
    }
    c_build.compile("antelope_mldsa_native_c");

    // 2. Assemble the upstream x86-64 AVX2 .S kernels WITH -mavx2 using GNU `as`.
    // Compiled second so linker order resolves C -> ASM symbols cleanly.
    let mut asm_build = cc::Build::new();
    asm_build
        .file(vendor_mldsa_dir.join("mldsa_native_asm.S"))
        .include(&csrc_dir)
        .include(&vendor_mldsa_dir)
        .define("MLD_CONFIG_FILE", Some("\"antelope_mldsa_config.h\""))
        .define("MLD_CONFIG_MULTILEVEL_WITH_SHARED", None)
        .define("MLD_CONFIG_PARAMETER_SET", Some("65"))
        .flag("-mavx2")
        .flag("-mno-avx512f");
    asm_build.compile("antelope_mldsa_native_asm");

    println!("cargo:rustc-cfg=antelope_mldsa_native_enabled");
}
