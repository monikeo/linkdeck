// SPDX-License-Identifier: GPL-3.0-only
//! LinkDeck on the taskbar: one app for Windows, and a menu that goes straight to a screen.

use ld_core::Result;
use windows::Win32::Storage::EnhancedStorage::{PKEY_AppUserModel_ID, PKEY_Title};
use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, IPersistFile};
use windows::Win32::UI::Shell::Common::{IObjectArray, IObjectCollection};
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::Shell::{DestinationList, EnumerableObjectCollection, ICustomDestinationList, IShellLinkW, SetCurrentProcessExplicitAppUserModelID, ShellLink};
use windows::core::{HSTRING, Interface, h};

use crate::util::Ctx;

pub(crate) const APP: &str = "LinkDeck.LinkDeck";

/// Every LinkDeck program calls this first, so Windows treats them as one app on the taskbar and in its
/// notification settings.
pub fn one_app() {
    let _ = unsafe { SetCurrentProcessExplicitAppUserModelID(&HSTRING::from(APP)) };
}

/// Writes the entry for the Start menu into `folder`. It carries the same identity as the running app, so a
/// pinned entry and the open window share one taskbar button.
pub fn start_entry(folder: &std::path::Path) -> Result<()> {
    let me = std::env::current_exe().map(|p| HSTRING::from(p.as_os_str())).unwrap_or_default();
    let file = HSTRING::from(folder.join("LinkDeck.lnk").as_os_str());
    let run = || -> windows::core::Result<()> {
        // SAFETY: standard COM activation, and every object lives until the end of the block.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&me)?;
            link.SetIconLocation(&me, 0)?;
            link.SetDescription(h!("Wi-Fi, Bluetooth, USB, Ethernet, sound and traffic in one place"))?;
            let store: IPropertyStore = link.cast()?;
            store.SetValue(&PKEY_AppUserModel_ID, &PROPVARIANT::from(APP))?;
            store.Commit()?;
            link.cast::<IPersistFile>()?.Save(&file, true)
        }
    };
    run().ctx("write the Start menu entry")
}

/// Fills the menu of the taskbar button. Each task has a name and starts this program with one argument.
/// It runs on its own thread, because Windows writes the menu to a file.
pub fn tasks(all: Vec<(String, String)>) {
    std::thread::spawn(move || {
        // SAFETY: the thread is new, and COM ends with it.
        let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        let _ = fill(&all);
    });
}

fn fill(all: &[(String, String)]) -> Result<()> {
    let me = std::env::current_exe().map(|p| HSTRING::from(p.as_os_str())).unwrap_or_default();
    let run = || -> windows::core::Result<()> {
        // SAFETY: standard COM activation, and every object lives until the end of the block.
        unsafe {
            let list: ICustomDestinationList = CoCreateInstance(&DestinationList, None, CLSCTX_INPROC_SERVER)?;
            let mut most = 0;
            let _removed: IObjectArray = list.BeginList(&mut most)?;
            let tasks: IObjectCollection = CoCreateInstance(&EnumerableObjectCollection, None, CLSCTX_INPROC_SERVER)?;
            for (name, argument) in all {
                let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
                link.SetPath(&me)?;
                link.SetArguments(&HSTRING::from(argument))?;
                link.SetIconLocation(&me, 0)?;
                let store: IPropertyStore = link.cast()?;
                store.SetValue(&PKEY_Title, &PROPVARIANT::from(name.as_str()))?;
                store.Commit()?;
                tasks.AddObject(&link)?;
            }
            list.AddUserTasks(&tasks.cast::<IObjectArray>()?)?;
            list.CommitList()
        }
    };
    run().ctx("fill the taskbar menu")
}
