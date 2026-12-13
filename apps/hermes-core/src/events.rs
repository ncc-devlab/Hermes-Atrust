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

/// A fixed diagnostic category, never an upstream response, URL or credential.
pub fn failure_reason(mut error: &(dyn std::error::Error + 'static)) -> &'static str {
    loop {
        if let Some(error) = error.downcast_ref::<atrust_client::ClientError>() {
            match error {
                atrust_client::ClientError::Auth(error) => return failure_reason(error),
                atrust_client::ClientError::AuthenticationRequired => {
                    return "authentication_required";
                }
                _ => {}
            }
        }
        if let Some(error) = error.downcast_ref::<atrust_auth::AuthError>() {
            if error.is_session_invalid() {
                return "authentication_required";
            }
            match error {
                atrust_auth::AuthError::AuthenticationRejected { .. }
                | atrust_auth::AuthError::MissingOnlineUsername => return "authentication_required",
                atrust_auth::AuthError::UnexpectedStatus(_) => return "gateway_http_error",
                atrust_auth::AuthError::InvalidResponse(_)
                | atrust_auth::AuthError::InvalidSessionResponse(_) => {
                    return "invalid_gateway_response";
                }
                _ => {}
            }
        }
        if let Some(error) = error.downcast_ref::<hermes_transport::HttpTransportError>() {
            match error {
                hermes_transport::HttpTransportError::Timeout { .. } => return "gateway_timeout",
                hermes_transport::HttpTransportError::Request(error) if error.is_timeout() => {
                    return "gateway_timeout";
                }
                hermes_transport::HttpTransportError::Request(error) if error.is_connect() => {
                    return "gateway_connect_failed";
                }
                _ => {}
            }
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            match error.kind() {
                io::ErrorKind::AddrInUse => return "listener_address_in_use",
                io::ErrorKind::PermissionDenied => return "permission_denied",
                _ => {}
            }
        }
        let text = error.to_string();
        if text.contains("nonstandard Linux policy routing") {
            return "tun_policy_routing";
        }
        if text.contains("no TUN routes remain") || text.contains("empty route plan") {
            return "tun_empty_routes";
        }
        if text.contains("wintun") || text.contains("Wintun") {
            return "tun_wintun_missing";
        }
        if text.contains("Operation not permitted")
            || text.contains("Access is denied")
            || text.contains("EPERM")
        {
            return "permission_denied";
        }
        match error.source() {
            Some(source) => error = source,
            None => return "runtime_failed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_fixed_categories_without_server_messages() {
        let error = atrust_auth::AuthError::AuthenticationRejected {
            code: 75500002,
            message: "secret-server-content".into(),
        };
        assert_eq!(failure_reason(&error), "authentication_required");
        assert_eq!(
            failure_reason(&atrust_client::ClientError::Auth(error)),
            "authentication_required"
        );
        assert_eq!(
            failure_reason(&io::Error::from(io::ErrorKind::AddrInUse)),
            "listener_address_in_use"
        );
        assert_eq!(
            failure_reason(&io::Error::other("private-content")),
            "runtime_failed"
        );
    }
}
