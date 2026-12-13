/// Audited HTTP compatibility values for a known aTrust client profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthProtocolProfile {
    pub user_agent: &'static str,
    pub client_type: &'static str,
    pub platform: &'static str,
    pub language: &'static str,
}

const LINUX_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) aTrustTray/2.4.10.50 Chrome/83.0.4103.94 Electron/9.0.2 Safari/537.36 aTrustTray-Linux-Plat-Ubuntu-x64 SPCClientType";
const WINDOWS_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) aTrustTray/2.4.10.50 Chrome/83.0.4103.94 Electron/9.0.2 Safari/537.36 aTrustTray-Windows-Plat-x64 SPCClientType";
const MAC_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) aTrustTray/2.4.10.50 Chrome/83.0.4103.94 Electron/9.0.2 Safari/537.36 aTrustTray-Mac-Plat-x64 SPCClientType";

impl AuthProtocolProfile {
    /// Returns the aTrust `PlatformType` string matching the host OS.
    #[must_use]
    pub const fn current_os_platform() -> &'static str {
        if cfg!(target_os = "windows") {
            "Windows"
        } else if cfg!(target_os = "macos") {
            "Mac"
        } else {
            "Linux"
        }
    }

    /// Profile aligned with the host OS so `passportTokenExchange` and
    /// `passportTokenOnline` match the WebView session's recorded `platform`.
    #[must_use]
    pub fn for_current_os() -> Self {
        Self::for_platform(Self::current_os_platform())
    }

    /// Selects a profile for a persisted `platform` value (`Linux`, `Windows`, `Mac`).
    #[must_use]
    pub fn for_platform(platform: &str) -> Self {
        if platform.eq_ignore_ascii_case("windows") {
            Self {
                user_agent: WINDOWS_USER_AGENT,
                client_type: "SDPClient",
                platform: "Windows",
                language: "en-US",
            }
        } else if platform.eq_ignore_ascii_case("mac")
            || platform.eq_ignore_ascii_case("macos")
            || platform.eq_ignore_ascii_case("darwin")
        {
            Self {
                user_agent: MAC_USER_AGENT,
                client_type: "SDPClient",
                platform: "Mac",
                language: "en-US",
            }
        } else {
            Self::default()
        }
    }
}

impl Default for AuthProtocolProfile {
    fn default() -> Self {
        Self {
            user_agent: LINUX_USER_AGENT,
            client_type: "SDPClient",
            platform: "Linux",
            language: "en-US",
        }
    }
}
