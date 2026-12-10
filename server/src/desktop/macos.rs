use std::{
    collections::HashMap,
    ffi::{CStr, c_char},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

use iced::widget::image::Handle;
use iced::{Task, futures::stream};
use tokio::sync::mpsc;

use super::Message;

static EVENTS: OnceLock<mpsc::UnboundedSender<Message>> = OnceLock::new();
static IMAGE_PICKER: Mutex<Option<tokio::sync::oneshot::Sender<Option<PathBuf>>>> =
    Mutex::new(None);

unsafe extern "C" {
    fn kwetsbaarheden_start(callback: extern "C" fn(u8));
    fn kwetsbaarheden_actions(count: usize, known: bool, notify: bool);
    fn kwetsbaarheden_activate();
    fn kwetsbaarheden_replace_previous() -> bool;
    fn kwetsbaarheden_pick_image(callback: extern "C" fn(*const std::ffi::c_char));
    fn kwetsbaarheden_symbol(name: *const c_char, pixels: *mut u8, side: usize) -> bool;
}

pub fn symbol(name: &'static CStr, light: bool) -> Option<Handle> {
    type Symbols = HashMap<(&'static CStr, bool), Option<Handle>>;
    static SYMBOLS: Mutex<Option<Symbols>> = Mutex::new(None);
    let mut symbols = SYMBOLS.lock().ok()?;
    symbols
        .get_or_insert_with(HashMap::new)
        .entry((name, light))
        .or_insert_with(|| {
            const SIDE: usize = 64;
            let mut pixels = vec![0; SIDE * SIDE * 4];
            // The desktop view calls AppKit on the main thread.
            if !unsafe { kwetsbaarheden_symbol(name.as_ptr(), pixels.as_mut_ptr(), SIDE) } {
                return None;
            }
            for pixel in pixels.chunks_exact_mut(4) {
                pixel[..3].fill(if light { 255 } else { 77 });
            }
            Some(Handle::from_rgba(SIDE as u32, SIDE as u32, pixels))
        })
        .clone()
}

pub async fn pick_image() -> Option<PathBuf> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    {
        let mut picker = IMAGE_PICKER.lock().ok()?;
        if picker.is_some() {
            return None;
        }
        *picker = Some(sender);
    }
    unsafe { kwetsbaarheden_pick_image(image_picked) };
    receiver.await.ok().flatten()
}

extern "C" fn image_picked(path: *const std::ffi::c_char) {
    if let Ok(mut picker) = IMAGE_PICKER.lock()
        && let Some(sender) = picker.take()
    {
        let path = (!path.is_null()).then(|| {
            // AppKit owns the string for the duration of this callback.
            let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
            PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
        });
        let _ = sender.send(path);
    }
}

pub fn bundled() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.ancestors().nth(3).map(Path::to_path_buf))
        .is_some_and(|app| app.extension().is_some_and(|ext| ext == "app"))
}

pub fn replace_previous() -> anyhow::Result<()> {
    let _startup = super::access::lock_device_startup()?;
    // Called on the main thread before Iced starts AppKit.
    anyhow::ensure!(
        unsafe { kwetsbaarheden_replace_previous() },
        "Het vorige exemplaar van Kwetsbaarheden kon niet worden afgesloten"
    );
    Ok(())
}

pub fn start() -> Task<Message> {
    let (sender, receiver) = mpsc::unbounded_channel();
    if EVENTS.set(sender).is_err() {
        return Task::none();
    }
    // Iced boots on the main thread before finishing the AppKit launch.
    unsafe { kwetsbaarheden_start(event) };
    Task::run(
        stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|event| (event, receiver))
        }),
        |event| event,
    )
}

extern "C" fn event(action: u8) {
    let event = match action {
        0 => Message::OpenDevice(false),
        1 => Message::OpenDevice(true),
        3 => Message::QuitAgent,
        4 => Message::Wake,
        _ => return,
    };
    if let Some(sender) = EVENTS.get() {
        let _ = sender.send(event);
    }
}

pub fn running() -> bool {
    EVENTS.get().is_some()
}

pub fn actions(count: usize, known: bool, notify: bool) {
    unsafe { kwetsbaarheden_actions(count, known, notify) };
}

pub fn activate() {
    unsafe { kwetsbaarheden_activate() };
}
