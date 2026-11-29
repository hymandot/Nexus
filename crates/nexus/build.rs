use std::{env, process::Command};

fn main() {
    let rustc = env::var_os("RUSTC").expect("Cargo sets RUSTC");
    let version = Command::new(rustc)
        .arg("--version")
        .output()
        .expect("run rustc");
    assert!(version.status.success(), "rustc --version failed");
    let version = String::from_utf8(version.stdout).expect("rustc version must be UTF-8");
    println!("cargo:rustc-env=NEXUS_RUSTC={}", version.trim());
}
