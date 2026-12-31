// SPDX-License-Identifier: GPL-3.0-only
//! The first set of repair rules. Each one turns observed facts into a named cause and ordered steps.

use serde::{Deserialize, Serialize};

use crate::model::DeviceId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StepKind {
    ClearNameCache,
    RenewAddress,
    Reconnect,
    OpenSignInPage,
    StartWlanService,
    RestartAdapter,
    RollBackDriver,
    CopyNoteForIt,
    MoveToFasterBand,
    LowLatencyOn,
    RetryBluetooth,
    RestartBluetooth,
    PairAgain,
    QualityGuard,
    CheckCable,
    AllowOwnRule,
    BlockForAnHour,
    BlockAgain,
}

impl StepKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::ClearNameCache => "Clear the name cache",
            Self::RenewAddress => "Renew the network address",
            Self::Reconnect => "Reconnect",
            Self::OpenSignInPage => "Open the sign-in page",
            Self::StartWlanService => "Start the Wi-Fi service",
            Self::RestartAdapter => "Restart the adapter",
            Self::RollBackDriver => "Return to the previous driver",
            Self::CopyNoteForIt => "Copy a note for your IT team",
            Self::MoveToFasterBand => "Move to a 5 or 6 GHz access point",
            Self::LowLatencyOn => "Turn on low-latency mode",
            Self::RetryBluetooth => "Try the connection again",
            Self::RestartBluetooth => "Restart Bluetooth",
            Self::PairAgain => "Pair the device again",
            Self::QualityGuard => "Choose how the headset is used in calls",
            Self::CheckCable => "Reseat the plug, then try another cable or port",
            Self::AllowOwnRule => "Allow it in LinkDeck",
            Self::BlockForAnHour => "Block the program for an hour",
            Self::BlockAgain => "Send website lookups through LinkDeck again",
        }
    }

    /// Steps that cut a connection, restart a radio or need admin rights ask first. Bringing website blocking
    /// back is what the person chose already, and the helper service asks about anything new.
    pub fn asks_first(self) -> bool {
        !matches!(self, Self::ClearNameCache | Self::LowLatencyOn | Self::RetryBluetooth | Self::OpenSignInPage | Self::CopyNoteForIt | Self::BlockAgain)
    }

    pub fn undoable(self) -> bool {
        matches!(self, Self::LowLatencyOn | Self::MoveToFasterBand | Self::BlockForAnHour | Self::QualityGuard | Self::AllowOwnRule)
    }

    /// Steps only a person can do. The engine explains them and never pretends to run them.
    pub fn manual(self) -> bool {
        matches!(
            self,
            Self::OpenSignInPage | Self::CopyNoteForIt | Self::PairAgain | Self::QualityGuard | Self::CheckCable | Self::AllowOwnRule | Self::BlockForAnHour | Self::RollBackDriver
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RuleId {
    NoInternet,
    SignInWaiting,
    WifiMissing,
    WorkSignInBlocked,
    RadioClash,
    LagCycle,
    WorseDriver,
    BluetoothStuck,
    MuffledHeadset,
    SlowCable,
    OurOwnBlock,
    BusyProgram,
    NotBlocking,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Area {
    Wifi,
    Ethernet,
    Bluetooth,
    Internet,
}

impl RuleId {
    pub fn area(self) -> Area {
        match self {
            Self::NoInternet | Self::SignInWaiting | Self::OurOwnBlock | Self::BusyProgram | Self::NotBlocking => Area::Internet,
            Self::WifiMissing | Self::WorkSignInBlocked | Self::RadioClash | Self::LagCycle | Self::WorseDriver => Area::Wifi,
            Self::BluetoothStuck | Self::MuffledHeadset => Area::Bluetooth,
            Self::SlowCable => Area::Ethernet,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: RuleId,
    pub device: Option<DeviceId>,
    /// Short name of the fault, for the top of the flyout.
    pub title: String,
    /// The cause, in one plain sentence.
    pub cause: String,
    pub steps: Vec<StepKind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reach {
    Online,
    /// The Windows test page came back as something else: a hotel or airport sign-in.
    SignInPage,
    NoNames,
    None,
}

#[derive(Clone, Debug, Default)]
pub struct DriverChange {
    pub previous: String,
    pub current: String,
    pub drops_per_hour_before: f64,
    pub drops_per_hour_now: f64,
    pub same_networks: bool,
}

/// Everything the checks observed. A field stays empty when it was not checked, and then its rule stays quiet.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub link_up: bool,
    pub gateway_answers: Option<bool>,
    pub reach: Option<Reach>,
    /// The PC has, or had, a Wi-Fi radio.
    pub wifi_expected: bool,
    pub wifi_adapter: Option<bool>,
    pub wlan_service_running: Option<bool>,
    pub work_sign_in_mschapv2: bool,
    pub work_sign_in_failures: u32,
    /// The October 2026 update or a later one is installed.
    pub blocks_mschapv2: bool,
    pub wifi_on_2ghz: bool,
    pub faster_band_available: bool,
    pub bluetooth_audio_playing: bool,
    pub wifi_drops: u32,
    pub bluetooth_drops: u32,
    pub lag_cycle_seconds: Option<u32>,
    pub low_latency_on: bool,
    pub driver: Option<DriverChange>,
    pub stuck_device: Option<(DeviceId, String)>,
    /// Headset in call quality, and the program that uses its microphone.
    pub muffled: Option<(DeviceId, String, Option<String>)>,
    pub slow_cable: Option<(DeviceId, String)>,
    /// What failed, and the LinkDeck rule that stopped it.
    pub own_block: Option<(String, String)>,
    /// The program, and its share of the traffic in percent, while the delay is high.
    pub busy_program: Option<(String, u8)>,
    pub lag_high: bool,
    /// Why no website is refused although blocking is on.
    pub not_blocking: Option<String>,
}

/// Runs every rule. LinkDeck's own block comes first, because it is the cheapest to rule out.
pub fn diagnose(f: &Facts) -> Vec<Finding> {
    use RuleId as R;
    use StepKind as S;
    let mut out = Vec::new();
    let mut add = |rule, device: Option<&DeviceId>, title: &str, cause: String, steps: &[S]| {
        out.push(Finding { rule, device: device.cloned(), title: title.into(), cause, steps: steps.to_vec() });
    };

    if let Some((what, rule)) = &f.own_block {
        add(R::OurOwnBlock, None, "LinkDeck is blocking this", format!("{what} is stopped by your own LinkDeck rule: {rule}."), &[S::AllowOwnRule]);
    }
    if f.wifi_expected && (f.wifi_adapter == Some(false) || f.wlan_service_running == Some(false)) {
        let cause = if f.wlan_service_running == Some(false) {
            "The Windows Wi-Fi service is stopped."
        } else {
            "Windows no longer sees the Wi-Fi adapter."
        };
        add(R::WifiMissing, None, "Wi-Fi is missing", cause.into(), &[S::StartWlanService, S::RestartAdapter, S::RollBackDriver]);
    }
    match f.reach {
        Some(Reach::SignInPage) => add(
            R::SignInWaiting,
            None,
            "This network wants you to sign in",
            "The network answers every page with its own sign-in page.".into(),
            &[S::OpenSignInPage],
        ),
        Some(Reach::NoNames) if f.link_up && f.gateway_answers == Some(true) => add(
            R::NoInternet,
            None,
            "Connected, but no internet",
            "The router answers, but names such as example.com cannot be looked up.".into(),
            &[S::ClearNameCache, S::RenewAddress, S::Reconnect],
        ),
        Some(Reach::None) if f.link_up => {
            let cause = if f.gateway_answers == Some(false) {
                "The router does not answer."
            } else {
                "The router answers, but nothing beyond it does. The fault may be at your internet provider."
            };
            add(R::NoInternet, None, "Connected, but no internet", cause.into(), &[S::RenewAddress, S::Reconnect]);
        }
        _ => {}
    }
    if let Some(why) = &f.not_blocking {
        add(R::NotBlocking, None, "Website blocking is not working", why.clone(), &[S::BlockAgain]);
    }
    if f.work_sign_in_mschapv2 && f.blocks_mschapv2 && f.work_sign_in_failures >= 2 {
        add(
            R::WorkSignInBlocked,
            None,
            "Work Wi-Fi sign-in is blocked",
            "This network signs in with MS-CHAPv2, which Windows stopped allowing in October 2026 to protect your password. Your IT team has to change the network.".into(),
            &[S::CopyNoteForIt],
        );
    }
    if f.bluetooth_audio_playing && f.wifi_on_2ghz && f.wifi_drops > 0 && f.bluetooth_drops > 0 {
        let steps: &[S] = if f.faster_band_available { &[S::MoveToFasterBand] } else { &[] };
        let more = if f.faster_band_available { "" } else { " Turning on 5 GHz in the router's settings would end this." };
        add(
            R::RadioClash,
            None,
            "Wi-Fi and Bluetooth are in each other's way",
            format!("Both use the 2.4 GHz band, so the sound stutters.{more}"),
            steps,
        );
    }
    if let Some(s) = f.lag_cycle_seconds {
        let (cause, steps): (_, &[S]) = if f.low_latency_on {
            (format!("The delay jumps about every {s} seconds, even in low-latency mode, so the Wi-Fi driver scans on its own. The driver journal shows whether an older version was better."), &[])
        } else {
            (format!("The delay jumps about every {s} seconds, which matches Windows looking for other networks."), &[S::LowLatencyOn])
        };
        add(R::LagCycle, None, "Lag comes back on a fixed cycle", cause, steps);
    }
    if let Some(d) = &f.driver
        && d.same_networks && d.drops_per_hour_now >= 2.0 * d.drops_per_hour_before.max(0.05) {
            add(
                R::WorseDriver,
                None,
                "Wi-Fi got worse after a driver change",
                format!(
                    "Driver {} may be the cause: {:.1} drops an hour, against {:.1} with {}.",
                    d.current, d.drops_per_hour_now, d.drops_per_hour_before, d.previous
                ),
                &[S::RollBackDriver],
            );
        }
    if let Some((id, name)) = &f.stuck_device {
        add(
            R::BluetoothStuck,
            Some(id),
            &format!("{name} will not connect"),
            "It is paired, but it did not answer in time.".into(),
            &[S::RetryBluetooth, S::RestartBluetooth, S::PairAgain],
        );
    }
    if let Some((id, name, app)) = &f.muffled {
        let who = app.as_deref().unwrap_or("An app");
        add(R::MuffledHeadset, Some(id), &format!("{name} is in call quality"), format!("{who} is using its microphone."), &[S::QualityGuard]);
    }
    if let Some((id, why)) = &f.slow_cable {
        add(R::SlowCable, Some(id), "The cable link is slow", why.clone(), &[S::CheckCable]);
    }
    if let (Some((app, share)), true) = (&f.busy_program, f.lag_high)
        && *share >= 70 {
            let name = crate::traffic::short_name(app);
            add(
                R::BusyProgram,
                None,
                &format!("{name} is filling the connection"),
                format!("{name} uses {share}% of the traffic, and the delay is high."),
                &[S::BlockForAnHour],
            );
        }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(f: Facts) -> Finding {
        let mut v = diagnose(&f);
        assert_eq!(v.len(), 1, "{v:?}");
        v.remove(0)
    }

    fn id() -> DeviceId {
        DeviceId("bt:1".into())
    }

    #[test]
    fn a_healthy_pc_has_no_findings() {
        let f = Facts {
            link_up: true,
            gateway_answers: Some(true),
            reach: Some(Reach::Online),
            wifi_expected: true,
            wifi_adapter: Some(true),
            wlan_service_running: Some(true),
            wifi_on_2ghz: true,
            bluetooth_audio_playing: true,
            ..Facts::default()
        };
        assert!(diagnose(&f).is_empty());
        assert!(diagnose(&Facts::default()).is_empty());
    }

    /// One seeded fault per rule, as the phase 3 gate asks.
    #[test]
    fn every_rule_finds_its_seeded_fault() {
        let up = Facts { link_up: true, gateway_answers: Some(true), ..Facts::default() };
        assert_eq!(only(Facts { reach: Some(Reach::NoNames), ..up.clone() }).steps, [StepKind::ClearNameCache, StepKind::RenewAddress, StepKind::Reconnect]);
        assert_eq!(only(Facts { reach: Some(Reach::SignInPage), ..up.clone() }).rule, RuleId::SignInWaiting);
        assert_eq!(only(Facts { wifi_expected: true, wlan_service_running: Some(false), ..Facts::default() }).steps[0], StepKind::StartWlanService);
        assert_eq!(
            only(Facts { work_sign_in_mschapv2: true, blocks_mschapv2: true, work_sign_in_failures: 3, ..Facts::default() }).steps,
            [StepKind::CopyNoteForIt]
        );
        let clash = Facts { bluetooth_audio_playing: true, wifi_on_2ghz: true, wifi_drops: 1, bluetooth_drops: 2, faster_band_available: true, ..Facts::default() };
        assert_eq!(only(clash.clone()).steps, [StepKind::MoveToFasterBand]);
        assert!(only(Facts { faster_band_available: false, ..clash }).cause.contains("router"));
        assert_eq!(only(Facts { lag_cycle_seconds: Some(600), ..Facts::default() }).steps, [StepKind::LowLatencyOn]);
        assert!(only(Facts { lag_cycle_seconds: Some(600), low_latency_on: true, ..Facts::default() }).steps.is_empty());
        let d = DriverChange { previous: "1".into(), current: "2".into(), drops_per_hour_before: 0.5, drops_per_hour_now: 1.2, same_networks: true };
        assert_eq!(only(Facts { driver: Some(d.clone()), ..Facts::default() }).rule, RuleId::WorseDriver);
        assert!(diagnose(&Facts { driver: Some(DriverChange { same_networks: false, ..d }), ..Facts::default() }).is_empty());
        assert_eq!(only(Facts { stuck_device: Some((id(), "Buds".into())), ..Facts::default() }).steps.len(), 3);
        assert_eq!(only(Facts { muffled: Some((id(), "Buds".into(), Some("Teams".into()))), ..Facts::default() }).cause, "Teams is using its microphone.");
        assert_eq!(only(Facts { slow_cable: Some((id(), "slow".into())), ..Facts::default() }).rule, RuleId::SlowCable);
        assert_eq!(only(Facts { own_block: Some(("a".into(), "b".into())), ..Facts::default() }).rule, RuleId::OurOwnBlock);
        assert_eq!(only(Facts { busy_program: Some((r"C:\up.exe".into(), 90)), lag_high: true, ..Facts::default() }).rule, RuleId::BusyProgram);
        assert_eq!(only(Facts { not_blocking: Some("why".into()), ..Facts::default() }).steps, [StepKind::BlockAgain]);
    }

    #[test]
    fn admin_and_disruptive_steps_always_ask() {
        for s in [StepKind::StartWlanService, StepKind::RestartAdapter, StepKind::RollBackDriver, StepKind::Reconnect, StepKind::RestartBluetooth] {
            assert!(s.asks_first(), "{s:?}");
        }
    }
}
