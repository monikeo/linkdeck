// SPDX-License-Identifier: GPL-3.0-only
//! The icon, the version details and the manifest of every LinkDeck program. A build script writes them
//! as a Windows resource file, which Microsoft's linker and LLVM's both read, so no resource compiler
//! is needed. The tray icon uses the same picture.

use std::path::Path;

/// Sizes Windows asks for at 100% to 400% scaling, from the title bar to the taskbar.
const SIZES: [u32; 8] = [16, 20, 24, 32, 40, 48, 64, 96];

const ICON: u16 = 3;
const ICON_GROUP: u16 = 14;
const VERSION: u16 = 16;
const MANIFEST: u16 = 24;

/// Two links of a chain, as blue, green, red and transparency for each point, top row first. `warn` adds a dot.
pub fn picture(size: u32, warn: bool) -> Vec<u8> {
    let scale = size as f32 / 32.0;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    // The picture is described on a grid of 32, whatever the size.
    let at = |i: u32| (i as f32 + 0.5) / scale - 0.5;
    // How much of a point is covered by a shape whose edge is this far away.
    let cover = |inside: f32| (inside * scale + 0.5).clamp(0.0, 1.0);
    for y in (0..size).map(at) {
        for x in (0..size).map(at) {
            let far = |cx: f32, cy: f32| ((x - cx).powi(2) + (y - cy).powi(2)).sqrt();
            let ring = |cx, cy| cover(2.3 - (far(cx, cy) - 6.5).abs());
            let bar = if (x + y - 31.0).abs() < 8.0 { cover(2.3 - (x - y).abs() / 1.414) } else { 0.0 };
            let (mut a, mut c) = (ring(9.0, 9.0).max(ring(22.0, 22.0)).max(bar), [0xEA, 0x8E, 0x3B]);
            let dot = cover(6.0 - far(25.0, 7.0));
            if warn && dot > 0.0 {
                (a, c) = (dot, [0x1F, 0x8C, 0xF7]);
            }
            out.extend(c);
            out.push((a * 255.0) as u8);
        }
    }
    out
}

/// An icon image the way a resource holds it: a header, the rows from the bottom up, and an empty mask.
fn image(size: u32) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [40, size, size * 2] {
        b.extend(v.to_le_bytes());
    }
    b.extend([1, 0, 32, 0]);
    b.extend([0; 24]);
    let row = size as usize * 4;
    picture(size, false).chunks_exact(row).rev().for_each(|r| b.extend(r));
    // One bit for each point, in rows of whole 4 bytes. The transparency above does the work.
    b.extend(vec![0; (size.div_ceil(32) * 4 * size) as usize]);
    b
}

fn pad(b: &mut Vec<u8>) {
    b.resize(b.len().next_multiple_of(4), 0);
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// One node of `VS_VERSIONINFO`. `length` counts characters for text and bytes for everything else.
fn node(key: &str, value: &[u8], length: usize, text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0, 0];
    b.extend((length as u16).to_le_bytes());
    b.extend(u16::from(text).to_le_bytes());
    b.extend(wide(key));
    pad(&mut b);
    b.extend(value);
    for c in children {
        pad(&mut b);
        b.extend(c);
    }
    let whole = b.len() as u16;
    b[..2].copy_from_slice(&whole.to_le_bytes());
    b
}

fn version(program: &str, about: &str, number: &str) -> Vec<u8> {
    let mut parts = number.split(['.', '-']).map(|p| p.parse::<u16>().unwrap_or(0)).chain(std::iter::repeat(0));
    let [major, minor, patch] = std::array::from_fn(|_| parts.next().unwrap_or(0));
    let mut fixed = Vec::new();
    let (high, low) = (u32::from(major) << 16 | u32::from(minor), u32::from(patch) << 16);
    // Signature, layout version, file and product version, then flags: a program for Windows NT.
    for v in [0xFEEF_04BD, 0x1_0000, high, low, high, low, 0x3F, 0, 0x4_0004, 1, 0, 0, 0] {
        fixed.extend(v.to_le_bytes());
    }
    let texts = [("CompanyName", "LinkDeck"), ("FileDescription", about), ("FileVersion", number), ("InternalName", program), ("LegalCopyright", "GPL-3.0-only"), ("OriginalFilename", &format!("{program}.exe")), ("ProductName", "LinkDeck"), ("ProductVersion", number)];
    let texts: Vec<Vec<u8>> = texts.iter().map(|(k, t)| node(k, &wide(t), t.encode_utf16().count() + 1, true, &[])).collect();
    // US English, Unicode.
    let strings = node("StringFileInfo", &[], 0, true, &[node("040904B0", &[], 0, true, &texts)]);
    let languages = node("VarFileInfo", &[], 0, true, &[node("Translation", &[0x09, 0x04, 0xB0, 0x04], 4, false, &[])]);
    node("VS_VERSION_INFO", &fixed, fixed.len(), false, &[strings, languages])
}

/// Says that the program knows Windows 10 and 11, wants no administrator rights, reads long paths, and
/// uses the modern controls and the memory manager that keeps less in reserve.
fn manifest(program: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="LinkDeck.{program}" version="1.0.0.0"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application><supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/></application></compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
    <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    <heapType xmlns="http://schemas.microsoft.com/SMI/2020/WindowsSettings">SegmentHeap</heapType>
  </windowsSettings></application>
  <dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
</assembly>
"#
    )
}

/// One entry of a resource file. Kinds and names are numbers.
fn entry(out: &mut Vec<u8>, kind: u16, name: u16, data: &[u8]) {
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32u32.to_le_bytes());
    for v in [0xFFFF, kind, 0xFFFF, name] {
        out.extend(v.to_le_bytes());
    }
    out.extend([0; 4]);
    // Movable, pure and discardable, as resource compilers write it. The language is US English.
    out.extend(0x1030u16.to_le_bytes());
    out.extend(0x0409u16.to_le_bytes());
    out.extend([0; 8]);
    out.extend(data);
    pad(out);
}

/// The whole resource file of one program.
pub fn file(program: &str, about: &str, number: &str) -> Vec<u8> {
    let mut out = Vec::new();
    // An empty entry marks the 32-bit format.
    entry(&mut out, 0, 0, &[]);
    let mut group: Vec<u8> = [0u16, 1, SIZES.len() as u16].iter().flat_map(|v| v.to_le_bytes()).collect();
    for (i, size) in SIZES.iter().enumerate() {
        let (data, id) = (image(*size), i as u16 + 1);
        group.extend([*size as u8, *size as u8, 0, 0, 1, 0, 32, 0]);
        group.extend((data.len() as u32).to_le_bytes());
        group.extend(id.to_le_bytes());
        entry(&mut out, ICON, id, &data);
    }
    entry(&mut out, ICON_GROUP, 1, &group);
    entry(&mut out, VERSION, 1, &version(program, about, number));
    entry(&mut out, MANIFEST, 1, manifest(program).as_bytes());
    out
}

/// For build scripts: writes the file and hands it to the linker.
pub fn embed(program: &str, about: &str) {
    println!("cargo:rerun-if-changed=build.rs");
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }
    let path = Path::new(&var("OUT_DIR")).join("linkdeck.res");
    std::fs::write(&path, file(program, about, &var("CARGO_PKG_VERSION"))).expect("the resource file could not be written");
    println!("cargo:rustc-link-arg-bins={}", path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picture_has_every_point_and_a_visible_shape() {
        for size in SIZES {
            let p = picture(size, false);
            assert_eq!(p.len() as u32, size * size * 4);
            let solid = p.as_chunks::<4>().0.iter().filter(|c| c[3] > 200).count() as f32 / (size * size) as f32;
            assert!((0.1..0.5).contains(&solid), "{size}: {solid}");
        }
        assert_ne!(picture(32, false), picture(32, true));
    }

    #[test]
    fn every_entry_starts_at_a_multiple_of_four() {
        let b = file("ld-test", "A test", "1.2.3");
        let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        let (mut at, mut kinds) = (0, vec![]);
        while at < b.len() {
            assert_eq!((at % 4, word(at + 4)), (0, 32));
            kinds.push(u16::from_le_bytes([b[at + 10], b[at + 11]]));
            at += 32 + word(at).next_multiple_of(4);
        }
        assert_eq!(at, b.len());
        assert_eq!(kinds, [0, 3, 3, 3, 3, 3, 3, 3, 3, 14, 16, 24]);
    }

    #[test]
    fn the_version_tree_states_its_own_length() {
        let v = version("ld-test", "A test", "1.2.3");
        assert_eq!(usize::from(u16::from_le_bytes([v[0], v[1]])), v.len());
        let text = String::from_utf16_lossy(&v.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
        assert!(text.contains("ld-test.exe") && text.contains("1.2.3") && text.contains("A test"));
    }
}
