use std::{fs, io::Write, net::SocketAddr, path::Path};

use anyhow::{Context, Result, ensure};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use reqwest::Url;
use russh::keys::{Algorithm, PrivateKey, ssh_key::LineEnding};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const HOST_KEY: &str = "host-key.sec";
pub const QUALYS_PASSWORD: &str = "qualys-password.sec";
pub const JAMF_CLIENT_SECRET: &str = "jamf-client-secret.sec";
pub const SHARED_SECRET: &str = "shared-secret.sec";
pub const ADMIN_SECRET: &str = "admin-secret.sec";

const TEMPLATE: &str = r#"# Kwetsbaarhedenserver
listen = "127.0.0.1:2222"
Jamf = false

[qualys]
origin = ""
username = ""
tag = ""
"#;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub listen: SocketAddr,
    pub qualys: QualysSettings,
    #[serde(default, rename = "Jamf", alias = "jamf")]
    pub jamf: bool,
    pub jamf_pro: Option<JamfSettings>,
    #[serde(default)]
    pub remediation_hours: RemediationHours,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemediationHours {
    critical: u32,
    high: u32,
    medium: u32,
    low: u32,
}

impl Default for RemediationHours {
    fn default() -> Self {
        Self {
            critical: 72,
            high: 4 * 24,
            medium: 7 * 24,
            low: 14 * 24,
        }
    }
}

impl RemediationHours {
    pub fn for_severity(self, severity: Option<u8>) -> Option<u32> {
        Some(match severity {
            Some(5) => self.critical,
            Some(4) => self.high,
            Some(3) => self.medium,
            Some(1 | 2) => self.low,
            _ => return None,
        })
    }

    fn valid(self) -> bool {
        [self.critical, self.high, self.medium, self.low]
            .into_iter()
            .all(|hours| (1..=87_600).contains(&hours))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualysSettings {
    pub origin: Url,
    pub inventory_origin: Option<Url>,
    pub username: String,
    pub tag: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JamfSettings {
    pub origin: Url,
    pub client_id: String,
}

fn is_https_origin(origin: &Url) -> bool {
    origin.scheme() == "https"
        && origin.host().is_some()
        && origin.username().is_empty()
        && origin.password().is_none()
        && origin.path() == "/"
        && origin.query().is_none()
        && origin.fragment().is_none()
}

impl Settings {
    pub fn load(dir: &Path) -> Result<Self> {
        let body =
            fs::read_to_string(dir.join("config.toml")).context("Cannot read config.toml")?;
        let mut settings: Self =
            toml::from_str(&body).map_err(|_| anyhow::anyhow!("Invalid config.toml"))?;
        ensure!(
            is_https_origin(&settings.qualys.origin),
            "Configure a Qualys HTTPS origin without a path or credentials"
        );
        if let Some(origin) = &settings.qualys.inventory_origin {
            ensure!(
                is_https_origin(origin),
                "Configure a Qualys inventory HTTPS origin without a path or credentials"
            );
        }
        settings.qualys.username = settings.qualys.username.trim().to_owned();
        settings.qualys.tag = settings.qualys.tag.trim().to_owned();
        ensure!(
            !settings.qualys.username.is_empty() && !settings.qualys.username.contains(':'),
            "Configure a valid Qualys username"
        );
        ensure!(
            !settings.qualys.tag.is_empty() && !settings.qualys.tag.contains(','),
            "Configure exactly one Qualys asset tag"
        );
        ensure!(
            settings.remediation_hours.valid(),
            "Invalid remediation hours"
        );
        if settings.jamf {
            let jamf = settings
                .jamf_pro
                .as_mut()
                .context("Configure [jamf_pro] when Jamf is enabled")?;
            ensure!(
                is_https_origin(&jamf.origin),
                "Configure a Jamf Pro HTTPS origin without a path or credentials"
            );
            jamf.client_id = jamf.client_id.trim().to_owned();
            ensure!(
                !jamf.client_id.is_empty(),
                "Configure the Jamf Pro client_id"
            );
        }
        Ok(settings)
    }

    pub fn jamf_pro(&self) -> Option<&JamfSettings> {
        self.jamf_pro.as_ref().filter(|_| self.jamf)
    }

    pub fn scope(&self) -> Result<String> {
        Ok(serde_json::to_string(&(
            &self.qualys.origin.as_str(),
            &self.qualys.username,
            &self.qualys.tag,
        ))?)
    }
}

pub fn init(dir: &Path) -> Result<PrivateKey> {
    prepare_dir(dir)?;
    let config = dir.join("config.toml");
    if !config.exists() {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(config)?;
        file.write_all(TEMPLATE.as_bytes())?;
    }
    let path = dir.join(HOST_KEY);
    if path.exists() {
        return host_key(dir);
    }
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
    let encoded = key.to_openssh(LineEnding::LF)?;
    write_secret(dir, HOST_KEY, encoded.as_bytes(), false)?;
    Ok(key)
}

pub fn host_key(dir: &Path) -> Result<PrivateKey> {
    let secret = read_secret(dir, HOST_KEY)?;
    PrivateKey::from_openssh(secret.as_bytes()).context("Invalid stored SSH host key")
}

pub fn set_secret(dir: &Path, name: &str, input: Zeroizing<String>) -> Result<()> {
    ensure!(
        dir.join("config.toml").is_file(),
        "Run init before creating secrets"
    );
    ensure!(!input.is_empty(), "Secret must not be empty");
    if matches!(name, SHARED_SECRET | ADMIN_SECRET) {
        let other = if name == SHARED_SECRET {
            ADMIN_SECRET
        } else {
            SHARED_SECRET
        };
        if dir.join(other).is_file() {
            let previous = read_secret(dir, other)?;
            let hash = PasswordHash::new(&previous)
                .map_err(|_| anyhow::anyhow!("Ongeldig opgeslagen geheim"))?;
            ensure!(
                Argon2::default()
                    .verify_password(input.as_bytes(), &hash)
                    .is_err(),
                "Gebruik afzonderlijke geheimen voor gebruikers en beheerders"
            );
        }
        ensure!(
            (24..=256).contains(&input.len()),
            "Use a randomly generated shared secret of at least 24 characters"
        );
        let salt = SaltString::encode_b64(&rand::random::<[u8; 16]>())
            .map_err(|_| anyhow::anyhow!("Cannot generate salt"))?;
        let hash = Argon2::default()
            .hash_password(input.as_bytes(), &salt)
            .map_err(|_| anyhow::anyhow!("Cannot hash shared secret"))?
            .to_string();
        write_secret(dir, name, hash.as_bytes(), true)
    } else {
        write_secret(dir, name, input.as_bytes(), true)
    }
}

pub fn read_secret(dir: &Path, name: &str) -> Result<Zeroizing<String>> {
    let data =
        Zeroizing::new(fs::read(dir.join(name)).with_context(|| format!("Cannot read {name}"))?);
    let plaintext = platform_unprotect(&data)?;
    let value = Zeroizing::new(
        std::str::from_utf8(&plaintext)
            .context("Invalid stored secret")?
            .to_owned(),
    );
    ensure!(!value.is_empty(), "Stored secret is empty");
    Ok(value)
}

fn write_secret(dir: &Path, name: &str, value: &[u8], replace: bool) -> Result<()> {
    let encrypted = platform_protect(value)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&encrypted)?;
    file.as_file().sync_all()?;
    if replace {
        file.persist(dir.join(name))
            .context("Cannot replace secret")?;
    } else {
        file.persist_noclobber(dir.join(name))
            .context("Cannot create secret")?;
    }
    Ok(())
}

#[cfg(unix)]
fn prepare_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if !dir.exists() {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let metadata = fs::symlink_metadata(dir)?;
    ensure!(
        metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0,
        "The development data directory must be private (mode 0700)"
    );
    Ok(())
}

#[cfg(windows)]
fn prepare_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        ensure!(
            dir.join("config.toml").is_file(),
            "Move the existing directory before initialization"
        );
        return Ok(());
    }
    fs::create_dir(dir)?;
    if let Err(error) = crate::windows::set_initial_acl(dir) {
        let _ = fs::remove_dir(dir);
        return Err(error);
    }
    Ok(())
}

// The foreground runner on Unix is only for development and stores secrets in a private directory.
#[cfg(unix)]
fn platform_protect(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(input.to_owned()))
}

#[cfg(unix)]
fn platform_unprotect(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    platform_protect(input)
}

#[cfg(windows)]
fn platform_protect(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crate::windows::dpapi(input, true)
}

#[cfg(windows)]
fn platform_unprotect(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crate::windows::dpapi(input, false)
}
