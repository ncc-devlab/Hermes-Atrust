use std::io::{self, BufRead, Read};
use tokio::sync::watch;

/// A dedicated OS thread avoids Tokio stdin's uncancellable blocking read
/// keeping the runtime alive after SIGTERM or a bounded run finishes.
pub fn stdin_control(stop: watch::Sender<bool>) {
    std::thread::spawn(move || {
        let mut input = io::stdin().lock();
        loop {
            let mut line = Vec::new();
            match input.by_ref().take(4097).read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) if line.len() > 4096 => break,
                Ok(_) => {
                    let command = serde_json::from_slice::<serde_json::Value>(&line);
                    if command
                        .as_ref()
                        .ok()
                        .and_then(|v| v.get("command"))
                        .and_then(|v| v.as_str())
                        == Some("shutdown")
                    {
                        break;
                    }
                    if crate::events::emit(
                        "command_rejected",
                        serde_json::json!({"code":"unknown_command"}),
                    )
                    .is_err()
                    {
                        break;
                    }
                }
            }
        }
        stop.send_replace(true);
    });
}

pub async fn stopped(mut receiver: watch::Receiver<bool>) -> io::Result<()> {
    while !*receiver.borrow_and_update() {
        if receiver.changed().await.is_err() {
            break;
        }
    }
    Ok(())
}

pub async fn signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result, _ = terminate.recv() => Ok(()) }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}
