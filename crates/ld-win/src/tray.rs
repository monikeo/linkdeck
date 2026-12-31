// SPDX-License-Identifier: GPL-3.0-only
//! The tray icon, its menu, the global shortcut and quiet notices.

use ld_core::{Code, LdError, Result};
use std::cell::RefCell;
use windows::Win32::Foundation::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, PCWSTR, h};

use crate::util::{Ctx, wide};

const CALLBACK: u32 = WM_APP + 1;
const UPDATE: u32 = WM_APP + 2;
const SHORTCUT: u32 = WM_APP + 3;
const ICON_ID: u32 = 1;
/// The icon was chosen with the keyboard.
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;
/// The timer that tries to show the icon again.
const RETRY: usize = 1;
/// Explorer can take a while after sign-in. After two minutes only its own message counts.
const TRIES: u8 = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayEvent {
    Open,
    /// The pointer is over the icon, so the window can start before the click.
    Hover,
    Menu(usize),
    Shortcut,
    /// Windows signs out or shuts down. The program ends when this call returns.
    Ending,
}

/// What the tray shows. Send a new one from any thread with `Remote::update`.
#[derive(Clone, Debug, Default)]
pub struct Look {
    pub tip: String,
    pub warn: bool,
    /// Title and text of a notice to show once.
    pub notice: Option<(String, String)>,
}

pub struct Menu(pub Vec<(usize, String)>);

struct Inner {
    icon: [HICON; 2],
    taskbar_made: u32,
    look: Look,
    /// The number of the shortcut in use, 1 or 2.
    shortcut: i32,
    /// How often the icon may still be tried again.
    tries: u8,
    /// When the icon was chosen last, in Windows' milliseconds.
    chosen: Option<i32>,
    menu: Box<dyn Fn() -> Menu>,
    sink: Box<dyn Fn(TrayEvent)>,
}

thread_local! {
    static INNER: RefCell<Option<Inner>> = const { RefCell::new(None) };
}

/// Reaches the tray from other threads.
#[derive(Clone, Copy)]
pub struct Remote(isize);

impl Remote {
    pub fn update(self, look: Look) {
        let p = Box::into_raw(Box::new(look));
        let w = HWND(self.0 as *mut _);
        // SAFETY: the window procedure takes the box back. If posting fails it is taken back here.
        unsafe {
            if PostMessageW(Some(w), UPDATE, WPARAM(0), LPARAM(p as isize)).is_err() {
                drop(Box::from_raw(p));
            }
        }
    }

    /// Moves the shortcut to another letter, or switches it off. False when another program holds the
    /// new one. The old one stays in that case.
    pub fn shortcut(self, letter: Option<char>) -> bool {
        unsafe { SendMessageW(HWND(self.0 as *mut _), SHORTCUT, Some(WPARAM(letter.map_or(0, |c| c as usize))), None).0 != 0 }
    }

    pub fn quit(self) {
        let _ = unsafe { PostMessageW(Some(HWND(self.0 as *mut _)), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    }
}

fn copy_into(target: &mut [u16], text: &str) {
    let mut w: Vec<u16> = text.encode_utf16().take(target.len() - 1).collect();
    // Never cut a character in half.
    if w.last().is_some_and(|c| (0xD800..0xDC00).contains(c)) {
        w.pop();
    }
    target.fill(0);
    target[..w.len()].copy_from_slice(&w);
}

fn show(window: HWND, icon: HICON, look: &Look, message: NOTIFY_ICON_MESSAGE) -> bool {
    let mut d = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: ICON_ID,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP,
        uCallbackMessage: CALLBACK,
        hIcon: icon,
        ..Default::default()
    };
    copy_into(&mut d.szTip, &look.tip);
    if let Some((title, text)) = &look.notice {
        d.uFlags |= NIF_INFO;
        d.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
        copy_into(&mut d.szInfoTitle, title);
        copy_into(&mut d.szInfo, text);
    }
    // SAFETY: the struct is complete and valid for the call.
    unsafe {
        let ok = Shell_NotifyIconW(message, &d).as_bool();
        if ok && message == NIM_ADD {
            d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            let _ = Shell_NotifyIconW(NIM_SETVERSION, &d);
        }
        ok
    }
}

/// Changes the icon, or adds it if Windows does not have it. A busy Explorer refuses both for a moment.
/// Windows can call `procedure` while this waits for Explorer, so nothing stays borrowed meanwhile.
fn show_again(window: HWND) {
    let Some((icon, look)) = INNER.with_borrow(|i| i.as_ref().map(|i| (i.icon[usize::from(i.look.warn)], i.look.clone()))) else { return };
    let shown = show(window, icon, &look, NIM_MODIFY) || show(window, icon, &look, NIM_ADD);
    INNER.with_borrow_mut(|i| {
        let Some(i) = i else { return };
        if shown {
            i.look.notice = None;
        } else if i.tries > 0 {
            i.tries -= 1;
            // SAFETY: the timer belongs to this thread's own window.
            unsafe { SetTimer(Some(window), RETRY, 5000, None) };
        }
    });
}

/// Windows reports one click or key press as two messages, and the second one must not close what the first
/// one opened.
fn is_new(last: &mut Option<i32>, at: i32) -> bool {
    last.replace(at).is_none_or(|l| at.wrapping_sub(l) as u32 > 250)
}

/// Draws a small link symbol, so no image file is needed. The warning form adds an orange corner,
/// and the tip always says the same in words.
fn draw(warn: bool) -> Result<HICON> {
    const N: i32 = 32;
    let px = ld_res::picture(N as u32, warn);
    let and = vec![0u8; (N * N / 8) as usize];
    // SAFETY: both bit arrays have the size that 32 by 32 pixels need.
    unsafe { CreateIcon(None, N, N, 1, 32, and.as_ptr(), px.as_ptr()) }.ctx("draw the tray icon")
}

unsafe extern "system" fn procedure(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    let emit = |e| INNER.with_borrow(|i| i.as_ref().inspect(|i| (i.sink)(e)).is_some());
    match message {
        CALLBACK => {
            match (l.0 as u32) & 0xFFFF {
                WM_LBUTTONUP | NIN_SELECT | NIN_KEYSELECT => {
                    let at = unsafe { GetMessageTime() };
                    if INNER.with_borrow_mut(|i| i.as_mut().is_some_and(|i| is_new(&mut i.chosen, at))) {
                        emit(TrayEvent::Open);
                    }
                }
                NIN_POPUPOPEN => {
                    emit(TrayEvent::Hover);
                }
                WM_CONTEXTMENU => menu(window),
                _ => {}
            }
            LRESULT(0)
        }
        WM_HOTKEY => {
            emit(TrayEvent::Shortcut);
            LRESULT(0)
        }
        UPDATE => {
            // SAFETY: only `Remote::update` posts this message, with a box it gives away.
            let look = unsafe { Box::from_raw(l.0 as *mut Look) };
            INNER.with_borrow_mut(|i| {
                if let Some(i) = i {
                    i.look = *look;
                }
            });
            show_again(window);
            LRESULT(0)
        }
        WM_TIMER if w.0 == RETRY => {
            let _ = unsafe { KillTimer(Some(window), RETRY) };
            show_again(window);
            LRESULT(0)
        }
        SHORTCUT => {
            let old = INNER.with_borrow(|i| i.as_ref().map_or(1, |i| i.shortcut));
            let new = 3 - old;
            if w.0 != 0 && !hold(window, new, w.0 as u32) {
                return LRESULT(0);
            }
            let _ = unsafe { UnregisterHotKey(Some(window), old) };
            INNER.with_borrow_mut(|i| i.as_mut().map(|i| i.shortcut = new));
            LRESULT(1)
        }
        WM_ENDSESSION if w.0 != 0 => {
            emit(TrayEvent::Ending);
            LRESULT(0)
        }
        WM_DESTROY => {
            show(window, HICON::default(), &Look::default(), NIM_DELETE);
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => {
            // Explorer restarted, so the icon has to be added again.
            if INNER.with_borrow(|i| i.as_ref().is_some_and(|i| i.taskbar_made == message && message != 0)) {
                INNER.with_borrow_mut(|i| i.as_mut().map(|i| i.tries = TRIES));
                show_again(window);
            }
            unsafe { DefWindowProcW(window, message, w, l) }
        }
    }
}

/// Win + Shift + a letter, unless another program holds it.
fn hold(window: HWND, id: i32, letter: u32) -> bool {
    unsafe { RegisterHotKey(Some(window), id, MOD_WIN | MOD_SHIFT | MOD_NOREPEAT, letter) }.is_ok()
}

fn menu(window: HWND) {
    let Some(entries) = INNER.with_borrow(|i| i.as_ref().map(|i| (i.menu)().0)) else { return };
    // SAFETY: the menu is destroyed after use. The foreground call lets it close on an outside click.
    let chosen = unsafe {
        let Ok(m) = CreatePopupMenu() else { return };
        for (id, text) in &entries {
            let kind = if text.is_empty() { MF_SEPARATOR } else { MF_STRING };
            let _ = AppendMenuW(m, kind, *id, &HSTRING::from(text));
        }
        let mut p = POINT::default();
        let _ = GetCursorPos(&mut p);
        let _ = SetForegroundWindow(window);
        let id = TrackPopupMenu(m, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, p.x, p.y, None, window, None).0;
        let _ = DestroyMenu(m);
        id
    };
    if chosen > 0 {
        INNER.with_borrow(|i| i.as_ref().inspect(|i| (i.sink)(TrayEvent::Menu(chosen as usize))).is_some());
    }
}

/// Shows the icon and runs its message loop on this thread until `Remote::quit`.
/// `ready` receives the remote, and whether the shortcut could be registered.
pub fn run(tip: &str, shortcut: Option<char>, menu: impl Fn() -> Menu + 'static, sink: impl Fn(TrayEvent) + 'static, ready: impl FnOnce(Remote, bool)) -> Result<()> {
    let class = wide("LinkDeckTray");
    let wc = WNDCLASSW { lpfnWndProc: Some(procedure), lpszClassName: PCWSTR(class.as_ptr()), ..Default::default() };
    // SAFETY: the class and window belong to this thread, which also runs the loop.
    unsafe {
        RegisterClassW(&wc);
        let window = CreateWindowExW(WINDOW_EX_STYLE(0), PCWSTR(class.as_ptr()), h!("LinkDeck"), WINDOW_STYLE(0), 0, 0, 0, 0, None, None, None, None).ctx("create the tray icon")?;
        let inner = Inner {
            icon: [draw(false)?, draw(true)?],
            taskbar_made: RegisterWindowMessageW(h!("TaskbarCreated")),
            look: Look { tip: tip.into(), ..Look::default() },
            shortcut: 1,
            tries: TRIES,
            chosen: None,
            menu: Box::new(menu),
            sink: Box::new(sink),
        };
        // Explorer may still be starting right after sign-in. `TaskbarCreated` or the timer adds the icon then.
        INNER.set(Some(inner));
        show_again(window);
        ready(Remote(window.0 as isize), shortcut.is_some_and(|c| hold(window, 1, c as u32)));
        let mut m = MSG::default();
        loop {
            match GetMessageW(&mut m, None, 0, 0).0 {
                0 => return Ok(()),
                -1 => return Err(LdError::new(Code::Windows, "The tray icon stopped working.")),
                _ => {
                    let _ = TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_click_counts_once() {
        let mut last = None;
        assert!(is_new(&mut last, 1000));
        assert!(!is_new(&mut last, 1000) && !is_new(&mut last, 1010));
        assert!(is_new(&mut last, 1500));
        // The clock of Windows' messages starts again after 49 days.
        last = Some(i32::MAX - 10);
        assert!(!is_new(&mut last, i32::MIN + 10) && is_new(&mut last, i32::MIN + 5000));
    }
}
