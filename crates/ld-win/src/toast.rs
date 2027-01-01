// SPDX-License-Identifier: GPL-3.0-only
//! Windows notices with a button. While the program runs, Windows calls it back when somebody presses one, so
//! nothing else has to be registered.

use ld_core::Result;
use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Mutex;
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::{DateTime, IReference, PropertyValue, TypedEventHandler};
use windows::UI::Notifications::{NotificationSetting, ToastActivatedEventArgs, ToastNotification, ToastNotificationManager};
use windows::core::{HSTRING, IInspectable, Interface, Ref, h};

use crate::util::Ctx;

const BUTTON: &str = "button";
/// The button means nothing any more after this long, in seconds.
const LIFE: i64 = 3600;

/// Windows forgets what a button does together with the last reference to its notice.
static SHOWN: Mutex<VecDeque<ToastNotification>> = Mutex::new(VecDeque::new());
const KEPT: usize = 8;

fn escape(text: &str) -> String {
    text.chars().fold(String::with_capacity(text.len()), |mut out, c| {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // XML has no way to write the others.
            c if c < ' ' && !matches!(c, '\n' | '\t') => {}
            c => out.push(c),
        }
        out
    })
}

fn page(title: &str, text: &str, button: &str) -> String {
    let (title, text, button) = (escape(title), escape(text), escape(button));
    format!(
        r#"<toast launch="open"><visual><binding template="ToastGeneric"><text>{title}</text><text>{text}</text></binding></visual><actions><action content="{button}" arguments="{BUTTON}"/></actions><audio silent="true"/></toast>"#
    )
}

/// Shows a quiet notice with one button. A new one with the same `about` takes the place of the old one. `chosen`
/// gets true for the button and false for the notice itself. Whoever switched LinkDeck's notices off in Windows
/// gets none. The call fails where Windows does not know LinkDeck, such as for a portable copy.
pub fn show(about: &str, title: &str, text: &str, button: &str, chosen: impl Fn(bool) + Send + Sync + 'static) -> Result<()> {
    let run = || -> windows::core::Result<()> {
        let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(crate::taskbar::APP))?;
        if notifier.Setting()? != NotificationSetting::Enabled {
            return Ok(());
        }
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(page(title, text, button)))?;
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        // A tag has room for 64 characters, and a website name can have more.
        let mut short = DefaultHasher::new();
        about.hash(&mut short);
        toast.SetTag(&HSTRING::from(format!("{:x}", short.finish())))?;
        toast.SetGroup(h!("linkdeck"))?;
        let end = DateTime::from_unix_secs(crate::system::now() + LIFE);
        toast.SetExpirationTime(&PropertyValue::CreateDateTime(end)?.cast::<IReference<DateTime>>()?)?;
        toast.Activated(&TypedEventHandler::new(move |_, a: Ref<IInspectable>| {
            let what = a.ok().and_then(|a| a.cast::<ToastActivatedEventArgs>()).and_then(|a| a.Arguments());
            chosen(what.is_ok_and(|w| w == BUTTON));
            Ok(())
        }))?;
        notifier.Show(&toast)?;
        let mut shown = SHOWN.lock().unwrap();
        shown.push_back(toast);
        if shown.len() > KEPT {
            shown.pop_front();
        }
        Ok(())
    };
    run().ctx("show the notice")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_name_makes_a_sound_page() {
        for name in ["old.example", "<b>&\"'</b>", "a\u{0}b\u{1b}", "\u{1F600}", "]]>"] {
            let xml = XmlDocument::new().unwrap();
            xml.LoadXml(&HSTRING::from(page(name, name, name))).unwrap();
            let shown = xml.GetElementsByTagName(h!("text")).unwrap().GetAt(0).unwrap().InnerText().unwrap();
            assert_eq!(shown.to_string_lossy(), name.replace(['\u{0}', '\u{1b}'], ""));
        }
    }
}
