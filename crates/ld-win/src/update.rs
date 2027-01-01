// SPDX-License-Identifier: GPL-3.0-only
//! Checks and unpacks a new version of LinkDeck. The checks run twice: in the agent, and once more with
//! administrator rights, where no program of the person can change the files any more.

use ld_core::update::{KEY, Version, hex, offered};
use ld_core::{Code, LdError, Result};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows::Win32::Security::Cryptography::*;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::util::{Ctx, from_wide};

/// The name of the downloaded programs on this PC.
pub const ZIP: &str = "update.zip";
/// The value under HKLM that says why an update failed.
pub const REASON: &str = "update.failed";
const NO_WINDOW: u32 = 0x0800_0000;

struct Key(BCRYPT_KEY_HANDLE);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: made by Windows and destroyed once.
        let _ = unsafe { BCryptDestroyKey(self.0) };
    }
}

fn sha256(data: &[u8]) -> Result<[u8; 32]> {
    let mut out = [0; 32];
    unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, data, &mut out) }.ok().ctx("check the download")?;
    Ok(out)
}

/// ECDSA with the curve P-256 and SHA-256. Key and signature are two numbers of 32 bytes each.
fn is_signed(key: &[u8], data: &[u8], signature: &[u8]) -> Result<bool> {
    if key.len() != 64 || signature.len() != 64 {
        return Ok(false);
    }
    let mut blob = [BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes(), 32u32.to_le_bytes()].concat();
    blob.extend_from_slice(key);
    let (hash, mut k) = (sha256(data)?, BCRYPT_KEY_HANDLE::default());
    // SAFETY: every buffer is passed with its length, and the key outlives the call that uses it.
    unsafe {
        BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, None, BCRYPT_ECCPUBLIC_BLOB, &mut k, &blob, 0).ok().ctx("read the key for updates")?;
        let k = Key(k);
        Ok(BCryptVerifySignature(k.0, None, &hash, signature, BCRYPT_FLAGS(0)).is_ok())
    }
}

/// Whether the LinkDeck project signed this list. Without a key nothing counts as signed.
pub fn is_ours(sums: &[u8], signature: &[u8]) -> bool {
    is_signed(&hex(KEY).unwrap_or_default(), sums, signature).unwrap_or(false)
}

/// Says which version this is, when the LinkDeck project signed it and every byte is as it should be.
pub fn check(sums: &[u8], signature: &[u8], zip: &[u8]) -> Result<Version> {
    check_with(&hex(KEY).unwrap_or_default(), sums, signature, zip)
}

fn check_with(key: &[u8], sums: &[u8], signature: &[u8], zip: &[u8]) -> Result<Version> {
    let refuse = |why: &str| LdError::new(Code::Blocked, format!("{why} Nothing was installed."));
    if !is_signed(key, sums, signature)? {
        return Err(refuse("This update is not signed by the LinkDeck project."));
    }
    let (version, sum) = offered(&String::from_utf8_lossy(sums)).ok_or_else(|| refuse("This update has no programs for this kind of PC."))?;
    if sha256(zip)? != sum {
        return Err(refuse("The download is damaged. Try again."));
    }
    Ok(version)
}

/// Windows' own folder for programs. It does not come from the environment, which a program of the person can
/// change for programs with administrator rights too.
fn system_folder() -> PathBuf {
    let mut b = [0u16; 260];
    unsafe { GetSystemDirectoryW(Some(&mut b)) };
    PathBuf::from(from_wide(&b))
}

/// Takes exactly these files out of a zip, with the program that Windows brings along. Fails when one is missing.
pub fn unpack(zip: &Path, to: &Path, names: &[&str]) -> Result<()> {
    let out = Command::new(system_folder().join("tar.exe")).arg("-xf").arg(zip).arg("-C").arg(to).args(names).current_dir(to).creation_flags(NO_WINDOW).output();
    let out = out.map_err(|e| LdError::new(Code::Windows, format!("Windows could not unpack the update ({e}).")))?;
    if out.status.success() && names.iter().all(|n| to.join(n).is_file()) {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or("a file is missing").trim().to_string();
    Err(LdError::new(Code::Windows, format!("The update could not be unpacked ({why}).")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_core::update::zip_name;

    /// The key pair and the signature that RFC 6979 prints for tests, in A.2.5.
    const PRIVATE: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
    const PUBLIC: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
    const SAMPLE: &str = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";

    fn sign(data: &[u8]) -> Vec<u8> {
        let mut blob = [BCRYPT_ECDSA_PRIVATE_P256_MAGIC.to_le_bytes(), 32u32.to_le_bytes()].concat();
        blob.extend(hex(PUBLIC).unwrap());
        blob.extend(hex(PRIVATE).unwrap());
        let (mut k, mut out, mut n) = (BCRYPT_KEY_HANDLE::default(), vec![0; 64], 0);
        unsafe {
            BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, None, BCRYPT_ECCPRIVATE_BLOB, &mut k, &blob, 0).ok().unwrap();
            let k = Key(k);
            BCryptSignHash(k.0, None, &sha256(data).unwrap(), Some(&mut out), &mut n, BCRYPT_FLAGS(0)).ok().unwrap();
        }
        out
    }

    #[test]
    fn a_published_signature_is_recognised() {
        let (key, good) = (hex(PUBLIC).unwrap(), hex(SAMPLE).unwrap());
        assert!(is_signed(&key, b"sample", &good).unwrap());
        assert!(!is_signed(&key, b"Sample", &good).unwrap());
        assert!(!is_signed(&key, b"sample", &good[..63]).unwrap());
        assert!(!is_signed(&[], b"sample", &good).unwrap(), "without a key nothing counts as signed");
        let mut other = good;
        other[10] ^= 1;
        assert!(!is_signed(&key, b"sample", &other).unwrap());
    }

    #[test]
    fn only_the_signed_bytes_are_an_update() {
        let (key, zip) = (hex(PUBLIC).unwrap(), b"the programs".to_vec());
        let v = Version::parse("0.2.0").unwrap();
        let sum: String = sha256(&zip).unwrap().iter().map(|b| format!("{b:02x}")).collect();
        let sums = format!("{sum}  ./{}\n", zip_name(v)).into_bytes();
        let signature = sign(&sums);
        assert_eq!(check_with(&key, &sums, &signature, &zip).unwrap(), v);
        assert!(check_with(&key, &sums, &signature, b"other programs").unwrap_err().message.contains("damaged"));
        let renamed = String::from_utf8(sums.clone()).unwrap().replace("0.2.0", "9.9.9");
        assert!(check_with(&key, renamed.as_bytes(), &signature, &zip).unwrap_err().message.contains("not signed"), "an old version cannot pose as a new one");
        assert!(check_with(&[], &sums, &signature, &zip).is_err());
    }

    #[test]
    fn files_come_out_of_a_zip_by_name() {
        let dir = std::env::temp_dir().join(format!("linkdeck-zip-{}", std::process::id()));
        let (from, to) = (dir.join("from"), dir.join("to"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir_all(&to).unwrap();
        for n in ["a.exe", "b.exe", "other.txt"] {
            std::fs::write(from.join(n), n).unwrap();
        }
        let zip = dir.join("x.zip");
        let made = Command::new(system_folder().join("tar.exe")).args(["-a", "-cf"]).arg(&zip).arg("-C").arg(&from).args(["a.exe", "b.exe", "other.txt"]).status().unwrap();
        assert!(made.success());
        unpack(&zip, &to, &["a.exe", "b.exe"]).unwrap();
        assert_eq!(std::fs::read_to_string(to.join("b.exe")).unwrap(), "b.exe");
        assert!(!to.join("other.txt").exists());
        assert!(unpack(&zip, &to, &["a.exe", "missing.exe"]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}