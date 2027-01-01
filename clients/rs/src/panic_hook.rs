use std::{cell::Cell, panic, sync::Arc};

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

/// Installs a best-effort capture hook and invokes the previous hook afterward.
/// Call it from ordinary application setup.
pub fn install_panic_hook(client: Arc<TraceLoomClient>) {
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        match IN_PANIC.try_with(|flag| flag.replace(true)) {
            Ok(true) => {
                client.drop_reentrant();
                return;
            }
            Err(_) => {
                previous(info);
                return;
            }
            Ok(false) => {}
        }
        let _guard = PanicGuard;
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
}
