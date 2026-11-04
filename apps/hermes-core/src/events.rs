use std::io::{self, Write};

use serde_json::{Value, json};

/// stdout is exclusively the versioned JSON Lines lifecycle protocol.
pub fn emit(event: &str, data: Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(
        &mut out,
        &json!({
            "version": 1, "event": event, "pid": std::process::id(), "data": data
        }),
    )?;
    out.write_all(b"\n")?;
    out.flush()
}
