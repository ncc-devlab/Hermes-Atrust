//! Profile storage shared with the original desktop client.

use std::path::{Path, PathBuf};

use atrust_auth::StoredSession;
use hermes_model::GatewayEndpoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::{Host, Url};

pub type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    #[default]
    LocalProxy,
    SystemProxy,
    Tun,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(from = "RawProfile")]
pub struct Profile {
    pub name: String,
    pub address: String,
    pub domain: String,
    pub auto_proxy: bool,
    pub enable_tun: bool,
    pub socks_port: u16,
    pub http_port: u16,
    pub insecure_tls: bool,
    pub insecure_node_tls: bool,
}

#[derive(Deserialize)]
#[serde(default)]
struct RawProfile {
    name: String,
    address: String,
    domain: String,
    auto_proxy: Option<bool>,
    enable_tun: Option<bool>,
    mode: Option<ConnectionMode>,
    socks_port: u16,
    http_port: u16,
    insecure_tls: bool,
    insecure_node_tls: bool,
}

impl Default for RawProfile {
    fn default() -> Self {
        Self {
            name: "默认网关".into(),
            address: String::new(),
            domain: String::new(),
            auto_proxy: None,
            enable_tun: None,
            mode: None,
            socks_port: 21080,
            http_port: 21081,
            insecure_tls: false,
            insecure_node_tls: false,
        }
    }
}

impl From<RawProfile> for Profile {
    fn from(raw: RawProfile) -> Self {
        let (default_auto_proxy, default_tun) = match raw.mode {
            Some(ConnectionMode::LocalProxy) => (false, false),
            Some(ConnectionMode::SystemProxy) => (true, false),
            Some(ConnectionMode::Tun) => (false, true),
            None => (true, false),
        };
        Self {
            name: raw.name,
            address: raw.address,
            domain: raw.domain,
            auto_proxy: raw.auto_proxy.unwrap_or(default_auto_proxy),
            enable_tun: raw.enable_tun.unwrap_or(default_tun),
            socks_port: raw.socks_port,
            http_port: raw.http_port,
            insecure_tls: raw.insecure_tls,
            insecure_node_tls: raw.insecure_node_tls,
        }
    }
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            name: "默认网关".into(),
            address: String::new(),
            domain: String::new(),
            auto_proxy: true,
            enable_tun: false,
            socks_port: 21080,
            http_port: 21081,
            insecure_tls: false,
            insecure_node_tls: false,
        }
    }
}

impl Profile {
    pub fn endpoint(&self) -> Result<GatewayEndpoint> {
        let address = self.address.trim();
        let address = if address.contains("://") {
            address.into()
        } else {
            format!("https://{address}")
        };
        let invalid = || "请输入 HTTPS 网关地址，例如 https://gateway.example:443".to_string();
        let url = Url::parse(&address).map_err(|_| invalid())?;
        if url.scheme() != "https"
            || url.authority().contains('@')
            || !url.username().is_empty()
            || url.password().is_some()
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
        let host = match url.host().ok_or_else(invalid)? {
            Host::Domain(value) => value.to_lowercase(),
            Host::Ipv4(value) => value.to_string(),
            Host::Ipv6(value) => value.to_string(),
        };
        GatewayEndpoint::new(host, url.port().unwrap_or(443)).map_err(|_| invalid())
    }

    pub fn validate(&self) -> Result<()> {
        self.endpoint()?;
        if self.domain.trim().is_empty() {
            return Err("请先选择或填写登录域 ID".into());
        }
        if self.socks_port != 0 && self.socks_port == self.http_port {
            return Err("SOCKS5 与 HTTP 端口不能相同；0 表示自动分配".into());
        }
        Ok(())
    }

    pub fn origin(&self) -> Result<Url> {
        Url::parse(&format!("https://{}/", self.endpoint()?)).map_err(|_| "网关地址无效".into())
    }

    pub fn session_path(&self, directory: &Path) -> Result<PathBuf> {
        let endpoint = self.endpoint()?;
        // Match Python json.dumps([host, port, domain], ensure_ascii=True), including separators.
        let key = format!(
            "[{}, {}, {}]",
            ascii_json(endpoint.host()),
            endpoint.port(),
            ascii_json(self.domain.trim())
        );
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        Ok(directory.join("sessions").join(format!("{digest}.json")))
    }

    pub fn verify_session(&self, directory: &Path) -> Result<()> {
        self.validate()?;
        let invalid = || "该网关和登录域没有有效会话，请先完成网页登录".to_string();
        let session = StoredSession::load(&self.session_path(directory)?).map_err(|_| invalid())?;
        session
            .ensure_gateway(&self.endpoint()?)
            .map_err(|_| invalid())?;
        if session.login_domain.as_deref() != Some(self.domain.trim()) {
            return Err(invalid());
        }
        session.to_material().map_err(|_| invalid())?;
        Ok(())
    }
}

fn ascii_json(value: &str) -> String {
    let encoded = serde_json::to_string(value).expect("strings serialize");
    let mut result = String::new();
    for ch in encoded.chars() {
        if ch < '\u{7f}' {
            result.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                result.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    result
}

pub fn data_directory() -> Result<PathBuf> {
    // Keep the original Python client's configuration and sessions compatible.
    if let Some(path) = std::env::var_os("HERMES_CONFIG_DIR") {
        return Ok(PathBuf::from(path));
    }
    #[cfg(target_os = "windows")]
    let base = dirs::data_local_dir();
    #[cfg(target_os = "macos")]
    let base = dirs::data_dir();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let base = dirs::config_dir();
    let name = if cfg!(any(target_os = "windows", target_os = "macos")) {
        "Hermes"
    } else {
        "hermes"
    };
    Ok(base.ok_or("找不到用户配置目录")?.join(name))
}

pub fn read_profiles(directory: &Path) -> Result<Vec<Profile>> {
    match std::fs::read(directory.join("profiles.json")) {
        Ok(bytes) => {
            let profiles: Vec<Profile> =
                serde_json::from_slice(&bytes).map_err(|_| "配置文件无效，请检查 profiles.json")?;
            if profiles.is_empty() {
                return Err("配置文件中没有网关".into());
            }
            Ok(profiles)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(vec![Profile::default()]),
        Err(_) => Err("无法读取网关配置".into()),
    }
}

pub fn write_profiles(directory: &Path, profiles: &[Profile]) -> Result<()> {
    if profiles.is_empty() || profiles.len() > 100 {
        return Err("请保留 1–100 个网关配置".into());
    }
    std::fs::create_dir_all(directory).map_err(|_| "无法创建配置目录")?;
    let temporary = directory.join("profiles.pending.json");
    let bytes = serde_json::to_vec_pretty(profiles).map_err(|_| "配置编码失败")?;
    std::fs::write(&temporary, bytes).map_err(|_| "无法保存配置")?;
    std::fs::rename(temporary, directory.join("profiles.json"))
        .map_err(|_| "无法替换配置文件".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_and_sessions_match_python() {
        let mut profile = Profile {
            address: "https://GW.Example:8443/".into(),
            domain: "cas".into(),
            ..Profile::default()
        };
        assert_eq!(profile.endpoint().unwrap().host(), "gw.example");
        let path = profile.session_path(Path::new("/tmp")).unwrap();
        let key = "[\"gw.example\", 8443, \"cas\"]";
        assert_eq!(
            path.file_stem().unwrap().to_str().unwrap(),
            hex::encode(Sha256::digest(key.as_bytes()))
        );
        profile.domain = "认证🔒".into();
        assert_eq!(
            ascii_json(&profile.domain),
            "\"\\u8ba4\\u8bc1\\ud83d\\udd12\""
        );
        assert_ne!(path, profile.session_path(Path::new("/tmp")).unwrap());
        profile.address = "https://[::1]:8443".into();
        assert_eq!(profile.endpoint().unwrap().host(), "::1");
        for address in [
            "",
            "http://gw",
            "https://a:b@gw",
            "https://gw/path",
            "https://gw:0",
            "https://gw?secret=a",
        ] {
            profile.address = address.into();
            assert!(profile.endpoint().is_err(), "{address}");
        }
    }

    #[test]
    fn profiles_roundtrip_and_corrupt_file_is_preserved() {
        let directory = tempfile::tempdir().unwrap();
        write_profiles(directory.path(), &[Profile::default()]).unwrap();
        assert_eq!(read_profiles(directory.path()).unwrap().len(), 1);
        std::fs::write(directory.path().join("profiles.json"), b"broken").unwrap();
        assert!(read_profiles(directory.path()).is_err());
        assert_eq!(
            std::fs::read(directory.path().join("profiles.json")).unwrap(),
            b"broken"
        );
    }
}
