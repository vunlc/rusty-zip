//! Records the rustc version for the benchmark's "Compiler:" line (GetCompiler in
//! 7z2606-src/CPP/Windows/SystemInfo.cpp prints the compiler's __VERSION__).

fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let v = std::process::Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "rustc".into());
    println!("cargo:rustc-env=SZ_RUSTC_VERSION={v}");
    println!("cargo:rerun-if-env-changed=RUSTC");
}
