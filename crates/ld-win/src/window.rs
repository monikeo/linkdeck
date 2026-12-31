// SPDX-License-Identifier: GPL-3.0-only
//! The flyout: made once, kept ready out of sight, and placed beside the clock when it opens.
//!
//! The UI toolkit shows every window it makes and cannot hide one. So this module watches the
//! windows made on the UI thread, takes over the first one, and decides itself when it is seen.
//! Until the first picture is drawn the window is cloaked, which means Windows draws it but does
//! not show it. Once the toolkit has made the first frame of the filled window, its compositor is
//! asked to report when that frame has been processed. Only then does the flyout become visible.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use windows::Foundation::{AsyncActionCompletedHandler, EventHandler, IAsyncAction};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Dwm::*;
use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, GetDpiForWindow, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::Shell::{ABE_BOTTOM, ABE_LEFT, ABE_RIGHT, ABE_TOP, ABM_GETAUTOHIDEBAREX, ABM_GETSTATE, ABS_AUTOHIDE, APPBARDATA, SHAppBarMessage};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{BOOL, GUID, HRESULT, IInspectable, IUnknown, Interface, RuntimeName, interface};

use ld_core::Result;

use crate::util::{Ctx, from_wide};

const SHOW: u32 = WM_APP + 0x4C1;
const HIDE: u32 = WM_APP + 0x4C2;
const DRAWN: u32 = WM_APP + 0x4C3;
const QUIT: u32 = WM_APP + 0x4C4;
const FRAME: u32 = WM_APP + 0x4C5;
const PICTURE: u32 = WM_APP + 0x4C6;
const SETTLED: usize = 0x4C44;
/// Without an announcement for this long, the window is shown as it is.
const LATEST: u32 = 600;

/// The toolkit's own window class.
const CLASS: &str = "WinUIDesktopWin32WindowClass";
/// Space between the flyout and the edges of the work area, in units of 1/96 inch.
const GAP: i32 = 12;
/// A click on the tray icon first takes the focus away, which hides the flyout, and only then
/// arrives as "show". Within this time it means "close".
const SAME_CLICK: Duration = Duration::from_millis(300);

/// How the flyout looks and starts.
pub struct Plan {
    /// Size in units of 1/96 inch. The height shrinks on a small screen.
    pub width: i32,
    pub height: i32,
    /// Prepare it and stay out of sight.
    pub hidden: bool,
}

/// Reaches the flyout from any thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flyout(isize);

impl Flyout {
    fn post(self, message: u32) {
        let _ = unsafe { PostMessageW(Some(HWND(self.0 as *mut c_void)), message, WPARAM(0), LPARAM(0)) };
    }

    /// Opens the flyout, or closes it when it is already open and in front.
    pub fn toggle(self) {
        self.post(SHOW);
    }

    pub fn hide(self) {
        self.post(HIDE);
    }

    /// The window has been filled, so it may be seen as soon as that has been drawn.
    pub fn drawn(self) {
        self.post(DRAWN);
    }

    pub fn quit(self) {
        self.post(QUIT);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Cloaked until the first picture is drawn. `true` opens it then.
    Drawing(bool),
    Hidden,
    Open,
}

/// The same number in every LinkDeck program of this session.
fn page_message() -> u32 {
    static NUMBER: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *NUMBER.get_or_init(|| unsafe { RegisterWindowMessageW(windows::core::w!("LinkDeck.page")) })
}

/// Asks the LinkDeck window that runs already to show one of its pages.
pub fn ask_for_page(page: usize) {
    crate::system::allow_window_in_front();
    let _ = unsafe { PostMessageW(Some(HWND_BROADCAST), page_message(), WPARAM(page), LPARAM(0)) };
}

/// The toolkit's `Microsoft.UI.Xaml.Media.CompositionTarget`, as its metadata declares it. The first three
/// calls belong to every WinRT interface. Those that are not used here only keep the table in order.
#[interface("12a4be6f-6db1-5165-b622-d57ab782745b")]
unsafe trait IFrames: IUnknown {
    unsafe fn iids(&self) -> HRESULT;
    unsafe fn class_name(&self) -> HRESULT;
    unsafe fn trust_level(&self) -> HRESULT;
    unsafe fn add(&self, handler: *mut c_void, token: *mut i64) -> HRESULT;
    unsafe fn remove(&self, token: i64) -> HRESULT;
    unsafe fn add_rendered(&self, handler: *mut c_void, token: *mut i64) -> HRESULT;
    unsafe fn remove_rendered(&self, token: i64) -> HRESULT;
    unsafe fn add_lost(&self, handler: *mut c_void, token: *mut i64) -> HRESULT;
    unsafe fn remove_lost(&self, token: i64) -> HRESULT;
    unsafe fn compositor(&self, out: *mut *mut c_void) -> HRESULT;
}

/// `Microsoft.UI.Composition.ICompositor5`, and the place of `RequestCommitAsync` in its table.
const COMPOSITOR: GUID = GUID::from_u128(0xBB52D644_A030_5C19_B883_577DED739AE7);
const REQUEST_COMMIT: usize = 25;

struct Frames;

impl RuntimeName for Frames {
    const NAME: &'static str = "Microsoft.UI.Xaml.Media.CompositionTarget";
}

/// Sends `FRAME` to the window once the toolkit has made the first frame of the filled window.
fn first_frame(window: HWND) -> windows::core::Result<(IFrames, i64)> {
    let source: IFrames = windows::core::factory::<Frames, IFrames>()?;
    let (seen, to) = (AtomicU32::new(0), window.0 as isize);
    let handler = EventHandler::<IInspectable>::new(move |_, _| {
        // Each call comes just before a frame. So at the second one the first is done.
        if seen.fetch_add(1, Ordering::Relaxed) == 1 {
            let _ = unsafe { PostMessageW(Some(HWND(to as *mut c_void)), FRAME, WPARAM(0), LPARAM(0)) };
        }
        Ok(())
    });
    let mut token = 0;
    // SAFETY: the interface is the one the toolkit declares, and it keeps its own reference to the handler.
    unsafe { source.add(handler.as_raw(), &mut token) }.ok()?;
    Ok((source, token))
}

/// Sends `PICTURE` to the window once the compositor has processed everything drawn so far.
fn when_processed(window: HWND, source: &IFrames) -> windows::core::Result<()> {
    let to = window.0 as isize;
    // SAFETY: each pointer is written by the call before it and owned from then on. The table entry and its
    // signature are those of the toolkit's metadata for this interface, which never change once published.
    let commit = unsafe {
        let (mut raw, mut five, mut action) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
        source.compositor(&mut raw).ok()?;
        IInspectable::from_raw(raw).query(&COMPOSITOR, &mut five).ok()?;
        let five = IUnknown::from_raw(five);
        let table = *five.as_raw().cast::<*const *const c_void>();
        let request: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT = std::mem::transmute(*table.add(REQUEST_COMMIT));
        request(five.as_raw(), &mut action).ok()?;
        IAsyncAction::from_raw(action)
    };
    commit.SetCompleted(&AsyncActionCompletedHandler::new(move |_, _| {
        let _ = unsafe { PostMessageW(Some(HWND(to as *mut c_void)), PICTURE, WPARAM(0), LPARAM(0)) };
        Ok(())
    }))
}

struct Host {
    window: HWND,
    /// Held while the first picture is on its way.
    frames: Cell<Option<(IFrames, i64)>>,
    old: WNDPROC,
    plan: Plan,
    /// Another start of LinkDeck wants this page.
    page: Box<dyn Fn(usize)>,
    stage: Cell<Stage>,
    hidden_at: Cell<Option<Instant>>,
    quitting: Cell<bool>,
    changed: Box<dyn Fn(bool)>,
}

/// For pictures and measurements while somebody works at the PC: no window of this program takes the
/// keyboard, so no key press meant for another program ends up here.
pub static NO_FOCUS: AtomicBool = AtomicBool::new(false);

type Made = Box<dyn FnOnce(Flyout)>;

struct Waiting {
    plan: Plan,
    made: Made,
    page: Box<dyn Fn(usize)>,
    changed: Box<dyn Fn(bool)>,
}

thread_local! {
    static HOSTS: RefCell<HashMap<isize, Rc<Host>>> = RefCell::new(HashMap::new());
    static WAITING: RefCell<Option<Waiting>> = const { RefCell::new(None) };
}

fn host(window: HWND) -> Option<Rc<Host>> {
    HOSTS.with_borrow(|h| h.get(&(window.0 as isize)).cloned())
}

/// Turns the next window the toolkit makes on this thread into the flyout. `made` gets it as soon
/// as it exists, `changed` hears `true` when it opens and `false` when it closes, and `page` hears what
/// `ask_for_page` was given in another program.
pub fn next_is_flyout(plan: Plan, made: impl FnOnce(Flyout) + 'static, changed: impl Fn(bool) + 'static, page: impl Fn(usize) + 'static) -> Result<()> {
    WAITING.set(Some(Waiting { plan, made: Box::new(made), page: Box::new(page), changed: Box::new(changed) }));
    // SAFETY: the hook belongs to this thread and its procedure lives as long as the program.
    unsafe { SetWindowsHookExW(WH_CBT, Some(watch), None, GetCurrentThreadId()) }.map(|_| ()).ctx("prepare the window")
}

unsafe extern "system" fn watch(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    let window = HWND(w.0 as *mut c_void);
    match code as u32 {
        HCBT_CREATEWND => adopt(window),
        HCBT_ACTIVATE if NO_FOCUS.load(Ordering::Relaxed) => return LRESULT(1),
        // A flyout that is out of sight must not take the focus from the program in use.
        HCBT_ACTIVATE if host(window).is_some_and(|h| h.stage.get() != Stage::Open) => return LRESULT(1),
        _ => {}
    }
    unsafe { CallNextHookEx(None, code, w, l) }
}

fn adopt(window: HWND) {
    if WAITING.with_borrow(Option::is_none) {
        return;
    }
    let mut name = [0u16; 64];
    unsafe { GetClassNameW(window, &mut name) };
    if from_wide(&name) != CLASS {
        return;
    }
    let Some(Waiting { plan, made, page, changed }) = WAITING.take() else { return };
    // SAFETY: the new procedure passes everything on to the old one, which is kept for that.
    let old = unsafe { SetWindowLongPtrW(window, GWLP_WNDPROC, procedure as *const () as isize) };
    // SAFETY: Windows returned the procedure of this window's class. Both sides are pointer sized.
    let old = unsafe { std::mem::transmute::<isize, WNDPROC>(old) };
    let stage = Cell::new(Stage::Drawing(!plan.hidden));
    let host = Host { window, frames: Cell::new(None), old, plan, page, stage, hidden_at: Cell::new(None), quitting: Cell::new(false), changed };
    HOSTS.with_borrow_mut(|h| h.insert(window.0 as isize, Rc::new(host)));
    made(Flyout(window.0 as isize));
}

/// No title bar, border buttons or taskbar button, whatever the toolkit asks for.
fn plain(style: u32) -> u32 {
    style & !(WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME).0 | WS_POPUP.0
}

fn plain_ex(style: u32) -> u32 {
    style & !(WS_EX_APPWINDOW | WS_EX_WINDOWEDGE | WS_EX_DLGMODALFRAME).0 | (WS_EX_TOOLWINDOW | WS_EX_TOPMOST).0
}

unsafe extern "system" fn procedure(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    let Some(h) = host(window) else { return unsafe { DefWindowProcW(window, message, w, l) } };
    let pass = || unsafe { CallWindowProcW(h.old, window, message, w, l) };
    match message {
        m if m == page_message() => (h.page)(w.0),
        SHOW => h.asked(),
        HIDE => h.hide(),
        DRAWN => {
            h.frames.set(first_frame(window).ok());
            unsafe { SetTimer(Some(window), SETTLED, LATEST, None) };
        }
        FRAME => h.framed(),
        PICTURE => h.settled(),
        WM_TIMER if w.0 == SETTLED => h.settled(),
        QUIT => {
            h.quitting.set(true);
            let _ = unsafe { PostMessageW(Some(window), WM_CLOSE, WPARAM(0), LPARAM(0)) };
        }
        WM_CREATE => {
            let r = pass();
            h.dress();
            return r;
        }
        WM_STYLECHANGING => {
            // SAFETY: for this message `l` points to a STYLESTRUCT that may be changed.
            let s = unsafe { &mut *(l.0 as *mut STYLESTRUCT) };
            s.styleNew = if w.0 as i32 == GWL_EXSTYLE.0 { plain_ex(s.styleNew) } else { plain(s.styleNew) };
            return LRESULT(0);
        }
        WM_WINDOWPOSCHANGING if h.stage.get() == Stage::Hidden => {
            // SAFETY: for this message `l` points to a WINDOWPOS that may be changed.
            let p = unsafe { &mut *(l.0 as *mut WINDOWPOS) };
            p.flags = p.flags & !SWP_SHOWWINDOW | SWP_NOACTIVATE;
            return pass();
        }
        WM_ACTIVATE if w.0 as u32 & 0xFFFF == WA_INACTIVE && h.stage.get() == Stage::Open => {
            let r = pass();
            h.hide();
            return r;
        }
        WM_CLOSE if !h.quitting.get() => h.hide(),
        WM_NCDESTROY => {
            HOSTS.with_borrow_mut(|all| all.remove(&(window.0 as isize)));
            return pass();
        }
        _ => return pass(),
    }
    LRESULT(0)
}

impl Host {
    fn attribute(&self, which: DWMWINDOWATTRIBUTE, value: i32) {
        // SAFETY: each attribute used here takes four bytes.
        let _ = unsafe { DwmSetWindowAttribute(self.window, which, (&raw const value).cast(), 4) };
    }

    fn cloak(&self, on: bool) {
        self.attribute(DWMWA_CLOAK, i32::from(on));
    }

    fn dress(&self) {
        self.cloak(true);
        self.attribute(DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND.0);
        // The flyout is there at once. Windows would otherwise fade it in.
        self.attribute(DWMWA_TRANSITIONS_FORCEDISABLED, 1);
        // SAFETY: plain style changes on this thread's own window.
        unsafe {
            for (which, change) in [(GWL_STYLE, plain as fn(u32) -> u32), (GWL_EXSTYLE, plain_ex)] {
                let now = GetWindowLongPtrW(self.window, which) as u32;
                SetWindowLongPtrW(self.window, which, change(now) as isize);
            }
        }
        // The final size from the start, so the first picture is drawn once and not twice.
        self.place();
    }

    /// Bottom right on the screen with the pointer, or beside the taskbar where that sits elsewhere.
    fn place(&self) {
        let mut p = POINT::default();
        let mut m = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        let (mut dpi, mut other) = (96, 0);
        // SAFETY: every structure is valid for the call that fills it.
        unsafe {
            let _ = GetCursorPos(&mut p);
            let monitor = MonitorFromPoint(p, MONITOR_DEFAULTTOPRIMARY);
            let _ = GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi, &mut other);
            if !GetMonitorInfoW(monitor, &mut m).as_bool() {
                return;
            }
        }
        let free = without_bars(m.rcMonitor, m.rcWork, hidden_bars(m.rcMonitor));
        let r = beside_taskbar(m.rcMonitor, free, (self.plan.width, self.plan.height), dpi as i32);
        let _ = unsafe { SetWindowPos(self.window, Some(HWND_TOPMOST), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOACTIVATE) };
    }

    fn asked(&self) {
        // Windows can refuse the focus, for example when somebody clicks elsewhere while LinkDeck starts. The
        // flyout is then behind another window, and whoever asks for it again wants to see it.
        let in_front = || NO_FOCUS.load(Ordering::Relaxed) || unsafe { GetForegroundWindow() } == self.window;
        match self.stage.get() {
            Stage::Open if in_front() => self.hide(),
            Stage::Open => self.open(),
            Stage::Drawing(_) => self.stage.set(Stage::Drawing(true)),
            Stage::Hidden if self.hidden_at.get().is_some_and(|t| t.elapsed() < SAME_CLICK) => self.hidden_at.set(None),
            Stage::Hidden => self.open(),
        }
    }

    fn open(&self) {
        self.stage.set(Stage::Open);
        (self.changed)(true);
        self.place();
        unsafe {
            let _ = ShowWindow(self.window, SW_SHOW);
            self.cloak(false);
            let _ = SetForegroundWindow(self.window);
        }
    }

    /// The first frame is made. Now it has to reach the screen.
    fn framed(&self) {
        let Some((source, token)) = self.frames.take() else { return };
        // SAFETY: the token came from the same object. Without this the toolkit would draw for ever.
        let _ = unsafe { source.remove(token) };
        if when_processed(self.window, &source).is_err() {
            self.settled();
        }
    }

    /// The first picture is there, or it took too long.
    fn settled(&self) {
        let _ = unsafe { KillTimer(Some(self.window), SETTLED) };
        if let Some((source, token)) = self.frames.take() {
            // SAFETY: as above.
            let _ = unsafe { source.remove(token) };
        }
        self.drawn();
    }

    fn drawn(&self) {
        let Stage::Drawing(open) = self.stage.get() else { return };
        let _ = unsafe { DwmFlush() };
        if open {
            return self.open();
        }
        // Hide for real. The picture stays with the window, so the next opening is quick.
        self.stage.set(Stage::Hidden);
        unsafe {
            let _ = ShowWindow(self.window, SW_HIDE);
        }
        self.cloak(false);
        trim_memory();
    }

    fn hide(&self) {
        if self.stage.get() != Stage::Open {
            return;
        }
        self.stage.set(Stage::Hidden);
        self.hidden_at.set(Some(Instant::now()));
        unsafe {
            let _ = ShowWindow(self.window, SW_HIDE);
        }
        (self.changed)(false);
        trim_memory();
    }
}

/// How much room the taskbars take that hide themselves at the left, top, right and bottom of this screen.
fn hidden_bars(screen: RECT) -> [i32; 4] {
    let ask = |what: u32, edge: u32| {
        let mut a = APPBARDATA { cbSize: size_of::<APPBARDATA>() as u32, uEdge: edge, rc: screen, ..Default::default() };
        // SAFETY: the structure is valid and its size is given.
        unsafe { SHAppBarMessage(what, &mut a) }
    };
    if ask(ABM_GETSTATE, 0) as u32 & ABS_AUTOHIDE == 0 {
        return [0; 4];
    }
    [ABE_LEFT, ABE_TOP, ABE_RIGHT, ABE_BOTTOM].map(|edge| {
        let (bar, mut r) = (HWND(ask(ABM_GETAUTOHIDEBAREX, edge) as *mut c_void), RECT::default());
        // SAFETY: the rectangle is valid. A window that is gone by now only makes the call fail.
        if bar.is_invalid() || unsafe { GetWindowRect(bar, &mut r) }.is_err() {
            0
        } else if edge == ABE_LEFT || edge == ABE_RIGHT {
            r.right - r.left
        } else {
            r.bottom - r.top
        }
    })
}

/// Windows counts the place of a taskbar that hides itself as free. But it slides in just when the flyout
/// opens, because the pointer is at the icon beside the clock.
fn without_bars(screen: RECT, work: RECT, [left, top, right, bottom]: [i32; 4]) -> RECT {
    RECT {
        left: work.left.max(screen.left + left),
        top: work.top.max(screen.top + top),
        right: work.right.min(screen.right - right),
        bottom: work.bottom.min(screen.bottom - bottom),
    }
}

fn beside_taskbar(screen: RECT, work: RECT, (width, height): (i32, i32), dpi: i32) -> RECT {
    let px = |v: i32| v * dpi / 96;
    let gap = px(GAP);
    let w = px(width).min(work.right - work.left - 2 * gap);
    let h = px(height).min(work.bottom - work.top - 2 * gap);
    let left = if work.left > screen.left { work.left + gap } else { work.right - gap - w };
    let top = if work.top > screen.top { work.top + gap } else { work.bottom - gap - h };
    RECT { left, top, right: left + w, bottom: top + h }
}

/// Gives back the memory that a window out of sight does not need for now. Windows keeps the pages
/// for a while, so opening again stays quick.
fn trim_memory() {
    use windows::Win32::System::{ProcessStatus::K32EmptyWorkingSet, Threading::GetCurrentProcess};
    let _: BOOL = unsafe { K32EmptyWorkingSet(GetCurrentProcess()) };
}

/// What the user set in Windows that changes how a window must look.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Look {
    pub contrast: bool,
    /// Text size, from 1.0 to 2.25.
    pub text: f64,
}

impl Look {
    pub fn now() -> Self {
        use windows::UI::ViewManagement::UISettings;
        use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
        let mut c = HIGHCONTRASTW { cbSize: size_of::<HIGHCONTRASTW>() as u32, ..Default::default() };
        // SAFETY: the structure and its size match the question.
        let known = unsafe { SystemParametersInfoW(SPI_GETHIGHCONTRAST, c.cbSize, Some((&raw mut c).cast()), Default::default()) }.is_ok();
        let text = UISettings::new().and_then(|s| s.TextScaleFactor()).unwrap_or(1.0);
        Self { contrast: known && c.dwFlags.contains(HCF_HIGHCONTRASTON), text }
    }
}

/// What a normal window hears about itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Told {
    /// It was minimized (`false`) or is back (`true`).
    Seen(bool),
    /// A setting changed that can change the `Look`.
    Look,
}

struct Listener {
    seen: Cell<bool>,
    least: (i32, i32),
    tell: Box<dyn Fn(Told)>,
}

/// Calls back on the UI thread for as long as the window lives. `least` is its smallest size in units of 1/96
/// inch. The toolkit can set one too, but keeps the pixels of the first display, so on another display the
/// window could not be made as small.
pub fn follow(window: *mut c_void, least: (i32, i32), tell: impl Fn(Told) + 'static) {
    use windows::Win32::UI::Shell::SetWindowSubclass;
    // The picture from this program's file, in the sizes of the title bar and the taskbar.
    for (which, size) in [(ICON_SMALL, SM_CXSMICON), (ICON_BIG, SM_CXICON)] {
        // SAFETY: icon 1 is in every LinkDeck program. Windows owns a shared icon.
        unsafe {
            let own = windows::Win32::System::LibraryLoader::GetModuleHandleW(None).unwrap_or_default();
            let n = GetSystemMetrics(size);
            if let Ok(icon) = LoadImageW(Some(own.into()), windows::core::PCWSTR(std::ptr::without_provenance(1)), IMAGE_ICON, n, n, LR_SHARED) {
                SendMessageW(HWND(window), WM_SETICON, Some(WPARAM(which as usize)), Some(LPARAM(icon.0 as isize)));
            }
        }
    }
    let data = Box::into_raw(Box::new(Listener { seen: Cell::new(true), least, tell: Box::new(tell) }));
    // SAFETY: called on the thread of the window. `listen` frees the box when the window goes away.
    if !unsafe { SetWindowSubclass(HWND(window), Some(listen), 1, data as usize) }.as_bool() {
        // SAFETY: Windows did not take the box, so this is still the only owner.
        drop(unsafe { Box::from_raw(data) });
    }
}

unsafe extern "system" fn listen(window: HWND, message: u32, w: WPARAM, l: LPARAM, _: usize, data: usize) -> LRESULT {
    use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass};
    // SAFETY: the box from `follow` lives until the last message below.
    let me = unsafe { &*(data as *const Listener) };
    match message {
        WM_SIZE => {
            let seen = w.0 as u32 != SIZE_MINIMIZED;
            if me.seen.replace(seen) != seen {
                (me.tell)(Told::Seen(seen));
            }
        }
        WM_GETMINMAXINFO => {
            let r = unsafe { DefSubclassProc(window, message, w, l) };
            let dpi = unsafe { GetDpiForWindow(window) } as i32;
            // SAFETY: for this message `l` points to a MINMAXINFO that may be changed.
            unsafe { (*(l.0 as *mut MINMAXINFO)).ptMinTrackSize = POINT { x: me.least.0 * dpi / 96, y: me.least.1 * dpi / 96 } };
            return r;
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED => (me.tell)(Told::Look),
        WM_NCDESTROY => unsafe {
            let _ = RemoveWindowSubclass(window, Some(listen), 1);
            drop(Box::from_raw(data as *mut Listener));
        },
        _ => {}
    }
    unsafe { DefSubclassProc(window, message, w, l) }
}

/// Puts text on the clipboard. Call it from the thread of an open window.
pub fn copy_text(text: &str) -> Result<()> {
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow;
    const UNICODE_TEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    // SAFETY: the memory is as large as the text, and Windows owns it once SetClipboardData succeeds.
    unsafe {
        // Another program may hold the clipboard for a moment.
        let mut open = OpenClipboard(Some(GetActiveWindow()));
        for _ in 0..5 {
            if open.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            open = OpenClipboard(Some(GetActiveWindow()));
        }
        open.ctx("open the clipboard")?;
        let put = || -> windows::core::Result<()> {
            EmptyClipboard()?;
            let memory = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2)?;
            let to = GlobalLock(memory).cast::<u16>();
            if to.is_null() {
                return Err(windows::core::Error::from_thread());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), to, wide.len());
            let _ = GlobalUnlock(memory);
            SetClipboardData(UNICODE_TEXT, Some(HANDLE(memory.0)))?;
            Ok(())
        };
        let r = put();
        let _ = CloseClipboard();
        r.ctx("copy the text")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
        RECT { left, top, right, bottom }
    }

    #[test]
    fn the_flyout_sits_beside_the_taskbar() {
        let screen = rect(0, 0, 1920, 1080);
        let size = (360, 600);
        assert_eq!(beside_taskbar(screen, rect(0, 0, 1920, 1032), size, 96), rect(1548, 420, 1908, 1020));
        assert_eq!(beside_taskbar(screen, rect(0, 48, 1920, 1080), size, 96).top, 60, "taskbar at the top");
        assert_eq!(beside_taskbar(screen, rect(48, 0, 1920, 1080), size, 96).left, 60, "taskbar on the left");
    }

    #[test]
    fn a_taskbar_that_hides_itself_keeps_its_place() {
        let (screen, size) = (rect(0, 0, 1920, 1080), (360, 600));
        let place = |work, bars| beside_taskbar(screen, without_bars(screen, work, bars), size, 96);
        let shown = |work| beside_taskbar(screen, work, size, 96);
        assert_eq!(place(screen, [0, 0, 0, 48]), shown(rect(0, 0, 1920, 1032)));
        assert_eq!(place(screen, [0, 48, 0, 0]), shown(rect(0, 48, 1920, 1080)));
        assert_eq!(place(screen, [48, 0, 0, 0]), shown(rect(48, 0, 1920, 1080)));
        assert_eq!(place(rect(0, 0, 1920, 1032), [0; 4]), shown(rect(0, 0, 1920, 1032)), "a normal taskbar changes nothing");
        // The question itself works on every PC, whatever the taskbar does there.
        assert!(hidden_bars(screen).iter().all(|b| (0..1000).contains(b)));
    }

    #[test]
    fn the_flyout_never_leaves_a_small_or_scaled_screen() {
        for dpi in [96, 144, 192, 288] {
            for work in [rect(0, 0, 1366, 720), rect(-1920, 200, 0, 1240), rect(0, 0, 800, 560)] {
                let r = beside_taskbar(work, work, (360, 600), dpi);
                assert!(r.left >= work.left && r.top >= work.top && r.right <= work.right && r.bottom <= work.bottom, "{dpi} {r:?}");
            }
        }
    }

    #[test]
    fn the_toolkit_cannot_give_the_flyout_a_title_bar() {
        assert_eq!(plain(WS_OVERLAPPEDWINDOW.0 | WS_VISIBLE.0), WS_POPUP.0 | WS_VISIBLE.0);
        assert_eq!(plain_ex(WS_EX_APPWINDOW.0) & WS_EX_APPWINDOW.0, 0);
    }
}
