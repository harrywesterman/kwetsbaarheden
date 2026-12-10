use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
};

#[cfg(not(target_os = "macos"))]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::protocol::{DeviceList, Finding, FindingDetails, Operation, Overview, Solution};
use crate::transport::{ClientConfig, Connection};

use super::device_day;

const USER_DOMAIN: &str = "io.github.harrywesterman.kwetsbaarheden";
const ADMIN_DOMAIN: &str = "io.github.harrywesterman.kwetsbaarhedenbeheer";

pub async fn admin_data() -> Result<Box<Overview>, String> {
    admin_call(Operation::Overview).await
}

pub async fn host(id: u64) -> Result<Vec<Finding>, String> {
    admin_call(Operation::Host { id }).await
}
pub async fn affected(qid: u64) -> Result<Box<FindingDetails>, String> {
    admin_call(Operation::Finding { qid }).await
}
pub async fn save(operation: Operation) -> Result<Solution, String> {
    admin_call(operation).await
}
pub async fn change(operation: Operation) -> Result<(), String> {
    let _: serde_json::Value = admin_call(operation).await?;
    Ok(())
}
async fn admin_call<T: DeserializeOwned>(op: Operation) -> Result<T, String> {
    async {
        Connection::connect(&config(ADMIN_DOMAIN)?, true)
            .await?
            .call(op)
            .await
    }
    .await
    .map_err(message)
}

fn message(error: anyhow::Error) -> String {
    error.to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct DeviceSnapshot {
    pub list: DeviceList,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_automatic_day: Option<NaiveDate>,
}

pub(super) struct DeviceRead {
    pub snapshot: DeviceSnapshot,
    pub automatic: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DeviceReadMode {
    Daily,
    Manual,
    Wake,
}

#[derive(Serialize, Deserialize)]
struct Cached {
    source: String,
    serial: String,
    #[serde(flatten)]
    snapshot: DeviceSnapshot,
}

fn source(config: &ClientConfig) -> String {
    format!("{}:{} {}", config.host, config.port, config.fingerprint)
}

#[cfg(target_os = "macos")]
fn cache_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("Thuismap ontbreekt")?;
    Ok(PathBuf::from(home)
        .join("Library/Application Support")
        .join(USER_DOMAIN)
        .join("snapshot.json"))
}

#[cfg(target_os = "windows")]
fn cache_path() -> Result<PathBuf> {
    let appdata = std::env::var_os("APPDATA").context("APPDATA ontbreekt")?;
    Ok(PathBuf::from(appdata)
        .join("Kwetsbaarheden")
        .join("snapshot.json"))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn cache_path() -> Result<PathBuf> {
    bail!("Cacheen is niet beschikbaar voor dit platform")
}

fn stored(path: &Path, config: &ClientConfig, serial: &str) -> Option<Cached> {
    let data = std::fs::read(path).ok()?;
    let cached: Cached = serde_json::from_slice(&data).ok()?;
    (cached.source == source(config) && cached.serial == serial).then_some(cached)
}

fn open_local_lock(path: &Path, name: &str) -> Result<File> {
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let parent = path.parent().context("Cachepad ontbreekt")?;
    #[cfg(unix)]
    {
        if !parent.exists() {
            let builder = &mut std::fs::DirBuilder::new();
            builder.mode(0o700);
            if let Err(error) = builder.create(parent)
                && error.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(error.into());
            }
        }
        let info = std::fs::symlink_metadata(parent)?;
        ensure!(
            info.is_dir() && info.permissions().mode() & 0o077 == 0,
            "Cachemap is niet privé"
        );
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(parent)?;
    Ok(OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(parent.join(name))?)
}

#[cfg(target_os = "macos")]
pub(super) fn lock_device_startup() -> Result<File> {
    let lock = open_local_lock(&cache_path()?, "startup.lock")?;
    lock.lock()
        .context("Kan het starten van Kwetsbaarheden niet vergrendelen")?;
    Ok(lock)
}

fn lock_cache(path: &Path) -> Result<File> {
    let lock = open_local_lock(path, "snapshot.lock")?;
    lock.try_lock()
        .context("De lokale lijst wordt al bijgewerkt")?;
    Ok(lock)
}

pub(super) fn help_read() -> bool {
    cache_path().is_ok_and(|path| path.with_file_name("help-read").is_file())
}

pub(super) fn mark_help_read() -> Result<(), String> {
    cache_path()
        .and_then(|path| open_local_lock(&path, "help-read"))
        .map(|_| ())
        .map_err(message)
}

fn save_cache(path: &Path, cached: &Cached) -> Result<()> {
    use std::io::Write;
    let parent = path.parent().context("Cachepad ontbreekt")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut file, cached)?;
    file.flush()?;
    file.persist(path)?;
    Ok(())
}

pub(super) fn cached_device() -> Option<DeviceSnapshot> {
    let cfg = config(USER_DOMAIN).ok()?;
    let serial = serial().ok()?;
    stored(&cache_path().ok()?, &cfg, &serial).map(|cached| cached.snapshot)
}

pub(super) async fn device_data(mode: DeviceReadMode) -> Result<DeviceRead, String> {
    async {
        let config = config(USER_DOMAIN)?;
        let serial = serial()?;
        let path = cache_path()?;
        // Keep the date check and atomic snapshot write serialized across app instances.
        let _lock = lock_cache(&path)?;
        let previous = stored(&path, &config, &serial).map(|cached| cached.snapshot);
        let last_day = previous
            .as_ref()
            .and_then(|snapshot| snapshot.last_automatic_day);
        let daily_done = last_day.is_some_and(|day| day >= device_day(Utc::now()));
        if mode == DeviceReadMode::Daily
            && let Some(snapshot) = previous
            && daily_done
        {
            return Ok(DeviceRead {
                snapshot,
                automatic: false,
            });
        }
        let mut conn = Connection::connect(&config, false).await?;
        let list: DeviceList = conn
            .call(Operation::DeviceGet {
                serial: serial.clone(),
            })
            .await?;
        let today = device_day(Utc::now());
        let automatic = mode != DeviceReadMode::Manual && last_day.is_none_or(|day| day < today);
        let record = Cached {
            source: source(&config),
            serial,
            snapshot: DeviceSnapshot {
                list,
                last_automatic_day: if automatic { Some(today) } else { last_day },
            },
        };
        save_cache(&path, &record)?;
        Ok(DeviceRead {
            snapshot: record.snapshot,
            automatic,
        })
    }
    .await
    .map_err(message)
}

#[cfg(target_os = "macos")]
fn config(domain: &str) -> Result<ClientConfig> {
    use core_foundation::{
        base::{CFType, TCFType},
        number::CFNumber,
        string::CFString,
    };
    use core_foundation_sys::preferences::{
        CFPreferencesAppValueIsForced, CFPreferencesCopyAppValue,
    };
    let domain = CFString::new(domain);
    let value = |key: &str| -> Result<CFType> {
        let key = CFString::new(key);
        // These CFPreferences calls borrow live CFStrings. Copy returns an owned reference.
        unsafe {
            ensure!(
                CFPreferencesAppValueIsForced(
                    key.as_concrete_TypeRef(),
                    domain.as_concrete_TypeRef()
                ) != 0,
                "Het afgedwongen Jamf-profiel ontbreekt"
            );
            let ptr =
                CFPreferencesCopyAppValue(key.as_concrete_TypeRef(), domain.as_concrete_TypeRef());
            ensure!(!ptr.is_null(), "Het Jamf-profiel is onvolledig");
            Ok(CFType::wrap_under_create_rule(ptr))
        }
    };
    let string = |key: &str| {
        value(key)?
            .downcast::<CFString>()
            .map(|value| value.to_string())
            .context("Ongeldig Jamf-profiel")
    };
    let host = string("ServerHost")?;
    let port = value("ServerPort")?
        .downcast::<CFNumber>()
        .filter(|port| port.to_f64().is_some_and(|value| value.fract() == 0.0))
        .and_then(|port| port.to_i64())
        .and_then(|number| u16::try_from(number).ok())
        .filter(|port| *port != 0)
        .context("Ongeldige SSH-poort")?;
    let fingerprint = string("HostKeyFingerprint")?;
    let password = Zeroizing::new(string("SharedSecret")?);
    validate_config(&host, port, &fingerprint, password.as_str())?;
    Ok(ClientConfig {
        host,
        port,
        fingerprint,
        password,
    })
}

fn validate_config(host: &str, port: u16, fingerprint: &str, password: &str) -> Result<()> {
    ensure!(
        !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._:%".contains(&b))
            && port != 0
            && fingerprint.starts_with("SHA256:")
            && fingerprint.len() == 50
            && (24..=256).contains(&password.len()),
        "Ongeldige configuratie"
    );
    Ok(())
}

#[cfg(target_os = "windows")]
fn config(domain: &str) -> Result<ClientConfig> {
    let folder = match domain {
        USER_DOMAIN => "Kwetsbaarheden",
        ADMIN_DOMAIN => "Kwetsbaarhedenbeheer",
        _ => bail!("Onbekend configdomein"),
    };
    let program_data = std::env::var_os("ProgramData")
        .or_else(|| std::env::var_os("PROGRAMDATA"))
        .context("ProgramData ontbreekt")?;
    let path = std::path::PathBuf::from(program_data)
        .join(folder)
        .join("config.json");
    let data = std::fs::read_to_string(&path)
        .with_context(|| format!("Beheerde configuratie ontbreekt: {}", path.display()))?;
    let parsed: serde_json::Value =
        serde_json::from_str(&data).context("Beheerde configuratie is geen geldig JSON")?;
    let string = |key: &str| -> Result<String> {
        parsed
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .with_context(|| format!("Beheerde configuratie mist sleutel {key}"))
    };
    let host = string("serverHost")?;
    let port = parsed
        .get("serverPort")
        .and_then(serde_json::Value::as_u64)
        .and_then(|number| u16::try_from(number).ok())
        .filter(|port| *port != 0)
        .with_context(|| "Beheerde configuratie mist een geldige serverPort")?;
    let fingerprint = string("hostKeyFingerprint")?;
    let password = Zeroizing::new(string("sharedSecret")?);
    validate_config(&host, port, &fingerprint, password.as_str())?;
    Ok(ClientConfig {
        host,
        port,
        fingerprint,
        password,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn config(_: &str) -> Result<ClientConfig> {
    bail!("Deze pilot ondersteunt nog geen ander platform")
}

#[cfg(target_os = "macos")]
fn serial() -> Result<String> {
    let output = std::process::Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice", "-a"])
        .output()?;
    ensure!(
        output.status.success(),
        "Serienummer kon niet worden gelezen"
    );
    let entries: Vec<plist::Dictionary> = plist::from_bytes(&output.stdout)?;
    entries
        .first()
        .and_then(|entry| entry.get("IOPlatformSerialNumber"))
        .and_then(plist::Value::as_string)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .context("Deze Mac heeft geen leesbaar serienummer")
}

#[cfg(target_os = "windows")]
fn serial() -> Result<String> {
    let name = std::env::var("COMPUTERNAME").context("COMPUTERNAME ontbreekt")?;
    let normalized = name.trim().to_ascii_uppercase();
    ensure!(
        !normalized.is_empty() && normalized.len() <= 128 && normalized.is_ascii(),
        "Ongeldige computernaam"
    );
    Ok(normalized)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn serial() -> Result<String> {
    bail!("Apparaatdetectie is niet beschikbaar op dit platform")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_cache_retains_the_automatic_check_day_and_accepts_old_snapshots() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("privé").join("snapshot.json");
        let lock = lock_cache(&path)?;
        assert!(lock_cache(&path).is_err());
        let mut cached: Cached = serde_json::from_value(serde_json::json!({
            "source": "voorbeeld.invalid:2222 SHA256:fixture",
            "serial": "DEMO000001",
            "list": DeviceList::default(),
        }))?;
        assert!(cached.snapshot.last_automatic_day.is_none());
        let day = NaiveDate::from_ymd_opt(2026, 3, 29);
        cached.snapshot.last_automatic_day = day;
        save_cache(&path, &cached)?;
        drop(lock);

        let _lock = lock_cache(&path)?;
        let saved: Cached = serde_json::from_slice(&std::fs::read(path)?)?;
        assert_eq!(saved.snapshot.last_automatic_day, day);
        assert_eq!(saved.serial, "DEMO000001");
        Ok(())
    }
}
