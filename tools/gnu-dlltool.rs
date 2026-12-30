// SPDX-License-Identifier: GPL-3.0-only
//! Stands in for `dlltool` on the `x86_64-pc-windows-gnu` toolchain when MinGW is not installed.
//! That toolchain ships `dlltool` without the assembler it needs. This helper makes the same
//! import library with the LLVM linker that Rust ships. See docs/building.md.
//! The MSVC toolchain, which releases use, does not need it.

use std::path::PathBuf;
use std::process::{Command, exit};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned();
    let (Some(def), Some(dll), Some(out)) = (value("-d"), value("-D"), value("-l")) else {
        eprintln!("gnu-dlltool: expected -d <def> -D <dll> -l <library>");
        exit(2);
    };
    let machine = match value("-m").as_deref() {
        Some("arm64") => "arm64",
        Some("i386") => "x86",
        _ => "x64",
    };
    let body = std::fs::read_to_string(&def).expect("the .def file is readable");
    let named = format!("{def}.named.def");
    let exports = body.find("EXPORTS").map_or(body.as_str(), |at| &body[at..]);
    std::fs::write(&named, format!("LIBRARY \"{dll}\"\n{exports}")).expect("the .def folder is writable");

    let sysroot = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())).args(["--print", "sysroot"]).output().expect("rustc runs");
    let linker = PathBuf::from(String::from_utf8_lossy(&sysroot.stdout).trim()).join(r"lib\rustlib\x86_64-pc-windows-gnu\bin\rust-lld.exe");
    let status = Command::new(linker)
        .args(["-flavor", "link", "/lib", "/nologo"])
        .args([format!("/def:{named}"), format!("/machine:{machine}"), format!("/out:{out}")])
        .status()
        .expect("rust-lld runs");
    let _ = std::fs::remove_file(&named);
    exit(status.code().unwrap_or(1));
}
