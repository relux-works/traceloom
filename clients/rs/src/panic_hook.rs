use std::{
    cell::Cell,
    panic,
    sync::{Arc, Mutex, OnceLock, Weak},
};

use crate::{Level, TraceLoomClient, client::is_in_export, wire::Frame};

thread_local! {
    static IN_PANIC: Cell<bool> = const { Cell::new(false) };
}

struct PanicGuard;

impl Drop for PanicGuard {
    fn drop(&mut self) {
        let _ = IN_PANIC.try_with(|flag| flag.set(false));
    }
}

type ClientSlot = Mutex<Option<Arc<TraceLoomClient>>>;
static INSTALLED: OnceLock<Mutex<Weak<ClientSlot>>> = OnceLock::new();

/// Installs a best-effort capture hook or replaces the client of a live wrapper.
/// Call it from ordinary application setup.
pub fn install_panic_hook(client: Arc<TraceLoomClient>) {
    let mut handle = INSTALLED
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = handle.upgrade() {
        let previous_client = slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(client);
        drop(handle);
        drop(previous_client);
        return;
    }

    // The wrapper owns the slot so removing it also releases its client.
    let slot = Arc::new(Mutex::new(Some(client)));
    *handle = Arc::downgrade(&slot);
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        // Never block in the hook or hold the slot while invoking application code.
        let client = slot.try_lock().ok().and_then(|guard| guard.clone());
        match IN_PANIC.try_with(|flag| flag.replace(true)) {
            Ok(true) => {
                if let Some(client) = client {
                    client.drop_reentrant();
                }
                return;
            }
            Err(_) => {
                previous(info);
                return;
            }
            Ok(false) => {}
        }
        let _guard = PanicGuard;
        let Some(client) = client else {
            previous(info);
            return;
        };
        if is_in_export() {
            client.drop_reentrant();
        } else {
            let payload = info.payload();
            let message = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("non-string panic payload");
            let mut envelope = client.error_envelope("Panic", message);
            envelope.level = Level::Fatal;
            if let Some(location) = info.location() {
                envelope.frames.push(Frame {
                    module: String::new(),
                    function: String::new(),
                    path: crate::client::bounded_text(location.file()).to_owned(),
                    line: Some(location.line()),
                    col: Some(location.column()),
                    in_app: true,
                });
            }
            client.capture_envelope(envelope);
        }
        previous(info);
    }));
    drop(handle);
}
