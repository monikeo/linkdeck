// SPDX-License-Identifier: GPL-3.0-only
//! Cable speed, addresses, and the address settings that belong to each network.

use super::*;
use crate::desk::What;
use ld_core::command::{AddressInfo, Reply};
use ld_core::ethernet::{AddressSettings, FixedAddress, WhenCabled};

const CABLED: [WhenCabled; 3] = [WhenCabled::StepBack, WhenCabled::StayOn, WhenCabled::SwitchOff];

pub fn view(d: &Desk, to: &To) -> Sheet {
    let mut sheet = Sheet::default();
    if d.trial {
        sheet.top.push(trial(d, to));
    }
    let cables: Vec<&Device> = d.state.devices.values().filter(|x| x.kind == DeviceKind::Ethernet).collect();
    if !d.state.loaded.contains(&DeviceKind::Ethernet) {
        sheet.main.push(loading(d, "Looking for network adapters"));
    } else if cables.is_empty() {
        sheet.main.push(empty(d, Page::Ethernet.glyph(), "No Ethernet adapter", "Plug in a USB network adapter or a dock, and its cable appears here.", None));
    } else {
        let rows = cables.into_iter().map(|x| adapter(d, to, x));
        sheet.main.push(section("Cables", card(rows.collect())));
    }
    sheet.main.push(section("Addresses", listed(d, to, What::Addresses, "Reading the addresses", |r| addresses(d, to, r))));

    let chosen = CABLED.iter().position(|c| *c == d.state.settings.when_cabled).unwrap_or(0);
    let labels = ["Keep it ready, use the cable", "Use both", "Disconnect it"];
    let about = "What Wi-Fi does while a cable is in.";
    sheet.side.push(section("With a cable in", card(vec![choice_aside(d, "Wi-Fi", about, pick(d, to, "Wi-Fi while a cable is in", &labels, chosen, "cabled", |i| Command::Cabled { choice: CABLED[i] }))])));
    sheet
}

/// A new address is only kept when it works. Without an answer the old one returns by itself.
fn trial(d: &Desk, to: &To) -> View {
    let keep = act(d, to, Tone::Main, "Keep", "Keep the new settings", "keep", Command::AdapterConfirm);
    let back = act(d, to, Tone::Plain, "Go back", "Go back to the earlier settings", "restore", Command::AdapterRestore);
    card(vec![row(d, INFO, "Does the connection work?", "The new address settings go back by themselves after 20 seconds, unless you keep them.", vec![keep, back])])
}

fn adapter(d: &Desk, to: &To, x: &Device) -> View {
    let key = device_key(x);
    let mut side = vec![];
    if x.link == Link::Connected {
        let name = x.name.clone();
        side.push(act(d, to, Tone::Plain, "Use saved settings", &format!("Use the settings saved for this network on {}", x.name), "address", Command::AdapterProfile { name }));
    }
    let more = || {
        let mut all = form(d, to, x);
        all.extend(all_facts(d, to, &x.id.0, &x.name));
        all
    };
    unfolding(folding(d, to, Page::Ethernet.glyph(), &x.name, &about(d, x), side, &key), d.is_open(&key).then(more))
}

/// Reads the form. The sentence says what is missing.
fn typed(address: &str, prefix: &str, router: &str, names: &str) -> Result<AddressSettings, &'static str> {
    let name_servers = names.split([',', ' ']).filter(|s| !s.is_empty()).map(str::parse).collect::<Result<Vec<_>, _>>().map_err(|_| "A name server is an address such as 9.9.9.9.")?;
    if address.trim().is_empty() {
        return Ok(AddressSettings { fixed: None, name_servers });
    }
    let address = address.trim().parse().map_err(|_| "The address has four numbers, such as 192.168.1.20.")?;
    let prefix = if prefix.trim().is_empty() { 24 } else { prefix.trim().trim_start_matches('/').parse().map_err(|_| "The network size is a number, usually 24.")? };
    let gateway = if router.trim().is_empty() { None } else { Some(router.trim().parse().map_err(|_| "The router's address has four numbers, such as 192.168.1.1.")?) };
    let s = AddressSettings { fixed: Some(FixedAddress { address, prefix, gateway }), name_servers };
    s.check().map_err(|_| "This address, size and router do not fit together.")?;
    Ok(s)
}

fn form(d: &Desk, to: &To, x: &Device) -> Vec<View> {
    let mut all = vec![];
    let set = |settings: AddressSettings| Msg::Do("address".into(), Command::AdapterAddress { name: x.name.clone(), settings });
    let field = |id: &'static str, name: &str, hint: &str| held(d, v(input(d, to, id, name, hint).header(name)));
    all.push(v(strong("Fixed address")));
    all.push(field("ip", "Address", "192.168.1.20"));
    all.push(field("prefix", "Network size", "24"));
    all.push(field("router", "Router", "192.168.1.1"));
    all.push(field("names", "Name servers", "9.9.9.9, 1.1.1.1"));
    let settings = typed(d.field("ip"), d.field("prefix"), d.field("router"), d.field("names"));
    let some = ["ip", "names"].iter().any(|f| !d.field(f).trim().is_empty());
    let mut buttons = vec![];
    match settings {
        Ok(s) if some => buttons.push(acting(d, to, Tone::Main, "Try it", "Try these address settings", "address", set(s))),
        Ok(_) => {}
        Err(why) => all.push(v(quiet(d, why))),
    }
    buttons.push(acting(d, to, Tone::Plain, "Automatic", "Get the address from the router again", "address", set(AddressSettings::default())));
    all.push(v(line(S, buttons)));
    all.push(v(quiet(d, "LinkDeck asks for your permission first. A setting that cuts the connection goes back by itself.")));
    all
}

fn addresses(d: &Desk, to: &To, r: &Reply) -> View {
    let Reply::Addresses(all) = r else { return v(Border::new()) };
    let up: Vec<&AddressInfo> = all.iter().filter(|a| a.up && !a.addresses.is_empty()).collect();
    if up.is_empty() {
        return empty(d, INFO, "No network", "This PC has no address right now. Connect to Wi-Fi or plug in a cable.", None);
    }
    let rows = up.into_iter().map(|a| {
        let text = format!("{}\r\nAddress: {}\r\nRouter: {}\r\nName servers: {}\r\nHardware address: {}", a.adapter, a.addresses.join(", "), a.gateways.join(", "), a.name_servers.join(", "), a.mac);
        let copy = button(to, Tone::Quiet, "Copy", &format!("Copy the addresses of {}", a.adapter), Msg::Copy(text, "The addresses are on the clipboard."));
        let head = Grid::new().columns([GridLength::STAR, GridLength::Auto]).children((strong(&a.adapter).vertical_alignment(VerticalAlignment::Center), copy.grid_column(1)));
        let mut lines = vec![v(head), fact(d, "Address", &a.addresses.join("\n"))];
        for (name, list) in [("Router", &a.gateways), ("Name servers", &a.name_servers)] {
            if !list.is_empty() {
                lines.push(fact(d, name, &list.join("\n")));
            }
        }
        if a.link_mbps > 0 {
            lines.push(fact(d, "Link speed", &format!("{} Mbps", a.link_mbps)));
        }
        v(stack(S, lines).margin(L))
    });
    card(rows.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_form_says_what_is_wrong() {
        let s = typed("192.168.1.20", "", "192.168.1.1", "9.9.9.9, 1.1.1.1").unwrap();
        assert_eq!((s.fixed.unwrap().prefix, s.name_servers.len()), (24, 2));
        assert_eq!(typed("", "", "", "").unwrap(), AddressSettings::default());
        assert!(typed("192.168.1", "", "", "").unwrap_err().contains("four numbers"));
        assert!(typed("192.168.1.20", "x", "", "").unwrap_err().contains("size"));
        assert!(typed("192.168.1.20", "24", "router", "").unwrap_err().contains("router"));
        assert!(typed("", "", "", "dns").unwrap_err().contains("name server"));
    }
}
