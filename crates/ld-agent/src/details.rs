// SPDX-License-Identifier: GPL-3.0-only
//! Hardware LinkDeck only shows, and every detail of any device, read when somebody asks.

use crate::other;
use crate::shared::Shared;
use ld_core::command::{Facts, Reply};
use ld_core::hardware::Part;
use ld_core::model::{Detail, Device, DeviceKind, Evidence, Link, State};
use ld_core::{LdError, Result};
use ld_win::net::{self, Adapter, AdapterKind};
use ld_win::{bt, details, usb};

const DISPLAY: &str = "display:";
const MOBILE: &str = "mobile:";
const PART: &str = "part:";

/// Displays, cameras, card readers and the other hardware of this PC.
pub fn read_parts() -> Vec<Device> {
    let device = |id: String, name: &str, part: Part, about: String| {
        let mut d = Device::new(id, DeviceKind::Other, name);
        (d.link, d.evidence) = (Link::Connected, Evidence::Verified);
        d.detail = Detail::Part { part, about };
        d
    };
    let mut all: Vec<Device> = details::displays().into_iter().map(|x| device(format!("{DISPLAY}{}", x.instance), &x.name, x.part(), x.picture())).collect();
    all.extend(net::adapters().unwrap_or_default().into_iter().filter(|a| a.kind == AdapterKind::Mobile).map(|a| {
        let about = net::mobile().map(|m| m.about()).unwrap_or_default();
        let mut d = device(format!("{MOBILE}{}", a.guid), &a.description, Part::Mobile, about);
        if !a.up {
            d.link = Link::Disconnected;
        }
        d
    }));
    all.extend(details::parts().into_iter().map(|x| {
        let mut d = device(format!("{PART}{}", x.instance), &x.name, x.part, String::new());
        d.note = x.problem;
        d
    }));
    all
}

/// “wifi” and “ethernet” mean the adapter in use, whatever its device is called.
fn named<'a>(state: &'a State, name: &str) -> Option<&'a Device> {
    let kind = match name {
        "wifi" | "wi-fi" => DeviceKind::Wifi,
        "ethernet" | "cable" => DeviceKind::Ethernet,
        _ => return state.find(name, None),
    };
    let mut all = state.devices.values().filter(|d| d.kind == kind);
    all.clone().find(|d| d.link == Link::Connected).or_else(|| all.next())
}

pub fn read(s: &Shared, state: &State, name: &str) -> Result<Reply> {
    let mut all = match name.trim().to_lowercase().as_str() {
        "bluetooth" => own_bluetooth(),
        n => of(s, state, named(state, n).ok_or_else(|| LdError::not_found(name))?),
    };
    all.retain(|f| !f.facts.is_empty());
    Ok(Reply::Details(all))
}

/// The Bluetooth radio of this PC.
fn own_bluetooth() -> Vec<Facts> {
    let mut all = vec![bt::radio_facts().unwrap_or_else(|e| {
        let mut f = Facts::new("This PC's Bluetooth");
        f.add("State", e.message);
        f
    })];
    all.extend(usb::radio_drivers().into_iter().find(|d| d.class == "bluetooth").map(|d| details::node(&d.instance)).unwrap_or_default());
    all
}

fn addresses(guid: &str) -> Vec<Facts> {
    let of = |a: Adapter| a.facts(ld_win::system::now());
    net::adapters().unwrap_or_default().into_iter().find(|a| a.guid.eq_ignore_ascii_case(guid)).map(of).unwrap_or_default()
}

fn of(s: &Shared, state: &State, d: &Device) -> Vec<Facts> {
    let id = d.id.0.as_str();
    let own = id.split_once(':').map_or("", |x| x.1);
    let node = || other::instance_of(s, state, id).map(|x| details::node(&x.0)).unwrap_or_default();
    let mut all = vec![];
    match d.kind {
        DeviceKind::Wifi => {
            if let Some(w) = &s.wlan
                && let Some(i) = w.interfaces().unwrap_or_default().into_iter().find(|i| i.id() == own) {
                    all.extend(w.facts(&i.guid));
                }
            all.extend(addresses(own));
            all.extend(node());
        }
        DeviceKind::Ethernet => {
            all.extend(addresses(own));
            all.extend(node());
        }
        DeviceKind::Usb => {
            if let Ok((instance, _)) = other::instance_of(s, state, id) {
                all.extend(details::usb(&instance));
                all.extend(details::node(&instance));
            }
        }
        DeviceKind::Bluetooth => {
            let same: Vec<_> = s.bluetooth.lock().unwrap().values().filter(|x| format!("{:012X}", x.address) == own).cloned().collect();
            all.extend(bt::facts(&same));
            if let Some(i) = same.first().and_then(|x| usb::bluetooth_instance(x.address)) {
                all.extend(details::node(&i));
            }
        }
        DeviceKind::Other => {
            if let Some(i) = id.strip_prefix(DISPLAY) {
                all.extend(details::displays().into_iter().find(|x| x.instance == i).map(|x| x.facts()));
                all.extend(details::node(i));
            } else if let Some(guid) = id.strip_prefix(MOBILE) {
                all.extend(net::mobile().map(|m| m.facts()));
                all.extend(addresses(guid));
            } else if let Some(i) = id.strip_prefix(PART) {
                all.extend(details::node(i));
            }
        }
    }
    all
}
