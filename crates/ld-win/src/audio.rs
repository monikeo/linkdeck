// SPDX-License-Identifier: GPL-3.0-only
//! Sound: endpoints, the default device, headset connect requests, and who holds the microphone.

use ld_core::command::AudioDevice;
use ld_core::{Code, LdError, Result};
use std::ffi::c_void;
use windows::Win32::Devices::FunctionDiscovery::{PKEY_Device_ContainerId, PKEY_Device_EnumeratorName, PKEY_Device_FriendlyName};
use windows::Win32::Foundation::PROPERTYKEY;
use windows::Win32::Media::Audio::*;
use windows::Win32::Media::KernelStreaming::*;
use windows::Win32::System::Com::StructuredStorage::PropVariantToStringAlloc;
use windows::Win32::System::Com::*;
use windows::core::{GUID, HRESULT, HSTRING, IUnknown, Interface, PCWSTR, implement, interface};

use crate::util::{Ctx, com, read_pwstr};

/// Undocumented, so it has no header. Only the last method matters; the ones before it keep the table in order.
#[interface("f8679f50-850a-41cf-9c72-430f290290c8")]
unsafe trait IPolicyConfig: IUnknown {
    unsafe fn get_mix_format(&self, a1: PCWSTR, a2: *mut c_void) -> HRESULT;
    unsafe fn get_device_format(&self, a1: PCWSTR, a2: i32, a3: *mut c_void) -> HRESULT;
    unsafe fn reset_device_format(&self, a1: PCWSTR) -> HRESULT;
    unsafe fn set_device_format(&self, a1: PCWSTR, a2: *mut c_void, a3: *mut c_void) -> HRESULT;
    unsafe fn get_processing_period(&self, a1: PCWSTR, a2: i32, a3: *mut i64, a4: *mut i64) -> HRESULT;
    unsafe fn set_processing_period(&self, a1: PCWSTR, a2: *mut i64) -> HRESULT;
    unsafe fn get_share_mode(&self, a1: PCWSTR, a2: *mut c_void) -> HRESULT;
    unsafe fn set_share_mode(&self, a1: PCWSTR, a2: *mut c_void) -> HRESULT;
    unsafe fn get_property_value(&self, a1: PCWSTR, a2: i32, a3: *const c_void, a4: *mut c_void) -> HRESULT;
    unsafe fn set_property_value(&self, a1: PCWSTR, a2: i32, a3: *const c_void, a4: *mut c_void) -> HRESULT;
    unsafe fn set_default_endpoint(&self, id: PCWSTR, role: ERole) -> HRESULT;
}
const POLICY_CONFIG_CLIENT: GUID = GUID::from_u128(0x870af99c_171d_4f9e_af0d_e63df40c2bc9);

fn enumerator() -> Result<IMMDeviceEnumerator> {
    com();
    unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }.ctx("open the sound system")
}

fn property(d: &IMMDevice, key: &PROPERTYKEY) -> Option<String> {
    // SAFETY: the value is read into an owned variant, and the string is freed after the copy.
    unsafe {
        let v = d.OpenPropertyStore(STGM_READ).ok()?.GetValue(key).ok()?;
        let p = PropVariantToStringAlloc(&v).ok()?;
        let s = read_pwstr(p);
        CoTaskMemFree(Some(p.0.cast()));
        Some(s).filter(|s| !s.is_empty())
    }
}

fn id_of(d: &IMMDevice) -> Option<String> {
    // SAFETY: Windows allocates the ID, and it is freed after the copy.
    unsafe {
        let p = d.GetId().ok()?;
        let s = read_pwstr(p);
        CoTaskMemFree(Some(p.0.cast()));
        Some(s)
    }
}

#[derive(Clone, Debug)]
pub struct Endpoint {
    pub id: String,
    pub name: String,
    pub output: bool,
    pub active: bool,
    /// `BTHENUM` is stereo Bluetooth, `BTHHFENUM` is the call-quality side of a headset.
    pub bus: String,
    pub container: Option<String>,
}

impl Endpoint {
    pub fn hands_free(&self) -> bool {
        self.bus.eq_ignore_ascii_case("BTHHFENUM")
    }
    pub fn bluetooth(&self) -> bool {
        self.bus.to_ascii_uppercase().starts_with("BTH")
    }
}

/// Active endpoints, plus the ones whose device is away when `all` is set.
pub fn endpoints(all: bool) -> Result<Vec<Endpoint>> {
    let e = enumerator()?;
    let mask = if all { DEVICE_STATE(DEVICE_STATE_ACTIVE.0 | DEVICE_STATE_UNPLUGGED.0 | DEVICE_STATE_NOTPRESENT.0) } else { DEVICE_STATE_ACTIVE };
    let mut out = Vec::new();
    for (flow, output) in [(eRender, true), (eCapture, false)] {
        // SAFETY: plain COM calls on live objects.
        unsafe {
            let list = e.EnumAudioEndpoints(flow, mask).ctx("list sound devices")?;
            for i in 0..list.GetCount().unwrap_or(0) {
                let Some((d, id)) = list.Item(i).ok().and_then(|d| { let id = id_of(&d)?; Some((d, id)) }) else { continue };
                out.push(Endpoint {
                    id,
                    name: ld_core::text::clean_name(&property(&d, &PKEY_Device_FriendlyName).unwrap_or_default()),
                    output,
                    active: d.GetState().is_ok_and(|s| s == DEVICE_STATE_ACTIVE),
                    bus: property(&d, &PKEY_Device_EnumeratorName).unwrap_or_default(),
                    container: property(&d, &PKEY_Device_ContainerId).map(|c| c.to_lowercase()),
                });
            }
        }
    }
    Ok(out)
}

pub fn list() -> Result<Vec<AudioDevice>> {
    let e = enumerator()?;
    let default = |flow| unsafe { e.GetDefaultAudioEndpoint(flow, eConsole) }.ok().and_then(|d| id_of(&d));
    let (out, input) = (default(eRender), default(eCapture));
    Ok(endpoints(false)?
        .into_iter()
        .map(|p| AudioDevice { default: Some(&p.id) == if p.output { out.as_ref() } else { input.as_ref() }, id: p.id, name: p.name, output: p.output })
        .collect())
}

fn is_default(e: &IMMDeviceEnumerator, id: &str) -> bool {
    [eRender, eCapture].into_iter().any(|f| unsafe { e.GetDefaultAudioEndpoint(f, eConsole) }.ok().and_then(|d| id_of(&d)).as_deref() == Some(id))
}

/// Changes the default device, then checks that it really changed.
pub fn set_default(id: &str) -> Result<()> {
    let e = enumerator()?;
    let failed = || LdError::new(Code::Unsupported, "This Windows version did not accept the change. Use Settings, System, Sound instead.");
    let id16 = HSTRING::from(id);
    // SAFETY: an undocumented interface, isolated here. A changed interface fails at activation, not at the call.
    unsafe {
        e.GetDevice(&id16).map_err(|_| LdError::not_found("that sound device"))?;
        let p: IPolicyConfig = CoCreateInstance(&POLICY_CONFIG_CLIENT, None, CLSCTX_ALL).map_err(|_| failed())?;
        for role in [eConsole, eMultimedia, eCommunications] {
            p.set_default_endpoint(PCWSTR(id16.as_ptr()), role).ok().map_err(|_| failed())?;
        }
    }
    if is_default(&e, id) { Ok(()) } else { Err(failed()) }
}

/// True when the undocumented switch can be used on this PC.
pub fn can_set_default() -> bool {
    com();
    unsafe { CoCreateInstance::<_, IPolicyConfig>(&POLICY_CONFIG_CLIENT, None, CLSCTX_ALL) }.is_ok()
}

/// Asks the Bluetooth audio driver to connect or disconnect a headset.
/// This is only a request: the headset is connected once its endpoint becomes active.
pub fn bluetooth_audio(container: &str, connect: bool) -> Result<()> {
    let e = enumerator()?;
    let targets: Vec<_> = endpoints(true)?.into_iter().filter(|p| p.bluetooth() && p.container.as_deref() == Some(container)).collect();
    if targets.is_empty() {
        return Err(LdError::new(Code::NotFound, "Windows has no sound device for this headset. Remove it and pair it again."));
    }
    let ask = |id: &str| -> windows::core::Result<()> {
        // SAFETY: COM calls on live objects; the property struct is fully set before use.
        unsafe {
            let topology: IDeviceTopology = e.GetDevice(&HSTRING::from(id))?.Activate(CLSCTX_ALL, None)?;
            let filter_id = topology.GetConnector(0)?.GetDeviceIdConnectedTo()?;
            let filter = e.GetDevice(PCWSTR(filter_id.0));
            CoTaskMemFree(Some(filter_id.0.cast()));
            let control: IKsControl = filter?.Activate(CLSCTX_ALL, None)?;
            let id = if connect { KSPROPERTY_ONESHOT_RECONNECT } else { KSPROPERTY_ONESHOT_DISCONNECT };
            let mut property = KSIDENTIFIER::default();
            property.Anonymous.Anonymous.Set = KSPROPSETID_BtAudio;
            property.Anonymous.Anonymous.Id = id.0 as u32;
            property.Anonymous.Anonymous.Flags = KSPROPERTY_TYPE_GET;
            let mut returned = 0;
            control.KsProperty(&property, size_of::<KSIDENTIFIER>() as u32, std::ptr::null_mut(), 0, &mut returned)
        }
    };
    // A headset has a stereo side and a call side. One accepted request is enough.
    let mut last = None;
    let accepted = targets.iter().filter(|t| ask(&t.id).map_err(|e| last = Some(e)).is_ok()).count();
    match last {
        Some(e) if accepted == 0 => Err(e).ctx("reach the headset's sound driver"),
        _ => Ok(()),
    }
}

/// Programs that hold a headset's call-quality microphone now: (container, process ID).
pub fn call_quality_users() -> Result<Vec<(String, u32)>> {
    let e = enumerator()?;
    let mut out = Vec::new();
    for p in endpoints(false)?.into_iter().filter(|p| !p.output && p.hands_free()) {
        let Some(container) = p.container else { continue };
        // SAFETY: COM calls on live objects.
        let users = || -> windows::core::Result<Vec<u32>> {
            unsafe {
                let m: IAudioSessionManager2 = e.GetDevice(&HSTRING::from(&p.id))?.Activate(CLSCTX_ALL, None)?;
                let s = m.GetSessionEnumerator()?;
                let mut pids = Vec::new();
                for i in 0..s.GetCount()? {
                    let c = s.GetSession(i)?;
                    if c.GetState()? == AudioSessionStateActive {
                        pids.push(c.cast::<IAudioSessionControl2>()?.GetProcessId()?);
                    }
                }
                Ok(pids)
            }
        };
        out.extend(users().unwrap_or_default().into_iter().map(|pid| (container.clone(), pid)));
    }
    Ok(out)
}

#[implement(IMMNotificationClient)]
struct Notify(Box<dyn Fn() + Send + Sync>);

impl IMMNotificationClient_Impl for Notify_Impl {
    fn OnDeviceStateChanged(&self, _: &PCWSTR, _: DEVICE_STATE) -> windows::core::Result<()> {
        (self.0)();
        Ok(())
    }
    fn OnDeviceAdded(&self, _: &PCWSTR) -> windows::core::Result<()> {
        (self.0)();
        Ok(())
    }
    fn OnDeviceRemoved(&self, _: &PCWSTR) -> windows::core::Result<()> {
        (self.0)();
        Ok(())
    }
    fn OnDefaultDeviceChanged(&self, _: EDataFlow, _: ERole, _: &PCWSTR) -> windows::core::Result<()> {
        (self.0)();
        Ok(())
    }
    fn OnPropertyValueChanged(&self, _: &PCWSTR, _: &PROPERTYKEY) -> windows::core::Result<()> {
        Ok(())
    }
}

/// Calls back when a sound device comes, goes or becomes the default. Ends when dropped.
pub struct Watch {
    enumerator: IMMDeviceEnumerator,
    client: IMMNotificationClient,
}

// SAFETY: both objects are free-threaded in the multithreaded apartment.
unsafe impl Send for Watch {}

impl Watch {
    pub fn new(on_change: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        let enumerator = enumerator()?;
        let client: IMMNotificationClient = Notify(Box::new(on_change)).into();
        unsafe { enumerator.RegisterEndpointNotificationCallback(&client) }.ctx("watch the sound devices")?;
        Ok(Self { enumerator, client })
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = unsafe { self.enumerator.UnregisterEndpointNotificationCallback(&self.client) };
    }
}

// ---- Microphone use ----------------------------------------------------------------------------

type Callback = std::sync::Arc<dyn Fn() + Send + Sync>;

#[implement(IAudioSessionEvents)]
struct SessionEvents(Callback);

impl IAudioSessionEvents_Impl for SessionEvents_Impl {
    fn OnDisplayNameChanged(&self, _: &PCWSTR, _: *const GUID) -> windows::core::Result<()> {
        Ok(())
    }
    fn OnIconPathChanged(&self, _: &PCWSTR, _: *const GUID) -> windows::core::Result<()> {
        Ok(())
    }
    fn OnSimpleVolumeChanged(&self, _: f32, _: windows::core::BOOL, _: *const GUID) -> windows::core::Result<()> {
        Ok(())
    }
    fn OnChannelVolumeChanged(&self, _: u32, _: *const f32, _: u32, _: *const GUID) -> windows::core::Result<()> {
        Ok(())
    }
    fn OnGroupingParamChanged(&self, _: *const GUID, _: *const GUID) -> windows::core::Result<()> {
        Ok(())
    }
    fn OnStateChanged(&self, _: AudioSessionState) -> windows::core::Result<()> {
        (self.0)();
        Ok(())
    }
    fn OnSessionDisconnected(&self, _: AudioSessionDisconnectReason) -> windows::core::Result<()> {
        (self.0)();
        Ok(())
    }
}

#[implement(IAudioSessionNotification)]
struct SessionCreated(Callback);

impl IAudioSessionNotification_Impl for SessionCreated_Impl {
    fn OnSessionCreated(&self, _: windows::core::Ref<IAudioSessionControl>) -> windows::core::Result<()> {
        (self.0)();
        Ok(())
    }
}

/// Calls back when a program starts or stops using the call-quality microphone of a headset.
/// Make a new one after every change of sound devices or programs. Costs nothing without such a headset.
pub struct MicrophoneUse {
    managers: Vec<(IAudioSessionManager2, IAudioSessionNotification)>,
    sessions: Vec<(IAudioSessionControl, IAudioSessionEvents)>,
}

// SAFETY: these objects are free-threaded in the multithreaded apartment.
unsafe impl Send for MicrophoneUse {}

impl MicrophoneUse {
    pub fn watch(on_change: impl Fn() + Send + Sync + 'static) -> Result<Self> {
        let call: Callback = std::sync::Arc::new(on_change);
        let e = enumerator()?;
        let mut this = Self { managers: vec![], sessions: vec![] };
        for p in endpoints(false)?.into_iter().filter(|p| !p.output && p.hands_free()) {
            let mut add = || -> windows::core::Result<()> {
                // SAFETY: COM calls on live objects. Listing the sessions once is what starts the notifications.
                unsafe {
                    let m: IAudioSessionManager2 = e.GetDevice(&HSTRING::from(&p.id))?.Activate(CLSCTX_ALL, None)?;
                    let list = m.GetSessionEnumerator()?;
                    let n: IAudioSessionNotification = SessionCreated(call.clone()).into();
                    m.RegisterSessionNotification(&n)?;
                    this.managers.push((m, n));
                    for i in 0..list.GetCount()? {
                        let c = list.GetSession(i)?;
                        let v: IAudioSessionEvents = SessionEvents(call.clone()).into();
                        c.RegisterAudioSessionNotification(&v)?;
                        this.sessions.push((c, v));
                    }
                }
                Ok(())
            };
            add().ctx("watch the headset's microphone")?;
        }
        Ok(this)
    }
}

impl Drop for MicrophoneUse {
    fn drop(&mut self) {
        for (c, v) in &self.sessions {
            let _ = unsafe { c.UnregisterAudioSessionNotification(v) };
        }
        for (m, n) in &self.managers {
            let _ = unsafe { m.UnregisterSessionNotification(n) };
        }
    }
}
