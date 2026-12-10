mod fleet;
mod jamf;
mod qualys;
mod settings;
mod ssh;
#[cfg(test)]
mod tests;
#[cfg(windows)]
mod windows;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use russh::keys::HashAlg;
use settings::{ADMIN_SECRET, JAMF_CLIENT_SECRET, QUALYS_PASSWORD, SHARED_SECRET, Settings};
use tokio::{net::TcpListener, sync::watch};
use zeroize::Zeroizing;

const VERSION: &str = match option_env!("KWETSBAARHEDEN_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Parser)]
#[command(version = VERSION, about)]
struct Cli {
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init,
    Install,
    Run,
    Doctor,
    Secrets {
        #[command(subcommand)]
        command: SecretCommand,
    },
    #[cfg(windows)]
    #[command(hide = true)]
    Service,
}

#[derive(Subcommand)]
enum SecretCommand {
    Set { name: SecretName },
}

#[derive(Clone, ValueEnum)]
enum SecretName {
    QualysPassword,
    JamfClientSecret,
    SharedSecret,
    AdminSecret,
}

fn main() -> std::process::ExitCode {
    match execute(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Kwetsbaarhedenserver: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn data_dir(path: Option<PathBuf>) -> Result<PathBuf> {
    match path {
        Some(path) if path.is_absolute() => Ok(path),
        Some(path) => Ok(std::env::current_dir()?.join(path)),
        #[cfg(windows)]
        None => Ok(PathBuf::from(
            std::env::var_os("ProgramData").context("Set ProgramData or --data-dir")?,
        )
        .join("Kwetsbaarhedenserver")),
        #[cfg(not(windows))]
        None => Ok(std::env::current_dir()?.join("kwetsbaarheden-data")),
    }
}

fn execute(cli: Cli) -> Result<()> {
    let dir = data_dir(cli.data_dir)?;
    match cli.command {
        Command::Init => {
            let key = settings::init(&dir)?;
            println!(
                "SSH host fingerprint: {}",
                key.public_key().fingerprint(HashAlg::Sha256)
            );
        }
        Command::Secrets {
            command: SecretCommand::Set { name },
        } => {
            let value = Zeroizing::new(rpassword::prompt_password("New secret: ")?);
            let confirm = Zeroizing::new(rpassword::prompt_password("Confirm secret: ")?);
            ensure!(*value == *confirm, "Secrets do not match");
            settings::set_secret(
                &dir,
                match name {
                    SecretName::QualysPassword => QUALYS_PASSWORD,
                    SecretName::JamfClientSecret => JAMF_CLIENT_SECRET,
                    SecretName::SharedSecret => SHARED_SECRET,
                    SecretName::AdminSecret => ADMIN_SECRET,
                },
                value,
            )?;
            println!("Secret stored. Restart Kwetsbaarhedenserver to apply it.");
        }
        Command::Install => {
            #[cfg(windows)]
            windows::install(&dir)?;
            #[cfg(not(windows))]
            anyhow::bail!("Windows service installation is available on Windows");
        }
        Command::Run => {
            init_logging();
            runtime()?.block_on(async {
                let (stop, receiver) = watch::channel(false);
                tokio::spawn(async move {
                    if tokio::signal::ctrl_c().await.is_ok() {
                        let _ = stop.send(true);
                    }
                });
                run(&dir, receiver, || Ok(())).await
            })?;
        }
        Command::Doctor => runtime()?.block_on(doctor(&dir))?,
        #[cfg(windows)]
        Command::Service => windows::dispatch(dir)?,
    }
    Ok(())
}

fn init_logging() {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

fn create_qualys(dir: &Path, config: &Settings) -> Result<qualys::Qualys> {
    qualys::Qualys::new(
        config.qualys.origin.clone(),
        config.qualys.username.clone(),
        settings::read_secret(dir, QUALYS_PASSWORD)?,
        config.qualys.tag.clone(),
    )
    .map(|qualys| qualys.with_inventory_origin(config.qualys.inventory_origin.clone()))
}

fn create_jamf(dir: &Path, config: &Settings) -> Result<Option<jamf::Jamf>> {
    config
        .jamf_pro()
        .map(|jamf| {
            jamf::Jamf::new(
                jamf.origin.clone(),
                jamf.client_id.clone(),
                settings::read_secret(dir, JAMF_CLIENT_SECRET)?,
            )
        })
        .transpose()
}

fn password_hash(dir: &Path, name: &str) -> Result<Arc<str>> {
    let hash = settings::read_secret(dir, name)?;
    argon2::PasswordHash::new(&hash)
        .map_err(|_| anyhow::anyhow!("Invalid stored SSH secret verifier"))?;
    Ok(Arc::from(hash.as_str()))
}

async fn run(
    dir: &Path,
    stop: watch::Receiver<bool>,
    ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let config = Settings::load(dir)?;
    let instance = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("server.lock"))
        .context("Cannot open the server instance lock")?;
    instance
        .try_lock()
        .context("Another server instance is using this data directory")?;
    let key = settings::host_key(dir)?;
    let hash = password_hash(dir, SHARED_SECRET)?;
    let qualys = create_qualys(dir, &config)?;
    let jamf = create_jamf(dir, &config)?;
    let listener = TcpListener::bind(config.listen)
        .await
        .context("Cannot open SSH listener")?;
    let scope = config.scope()?;
    let admin = password_hash(dir, ADMIN_SECRET)?;
    let api = fleet::Fleet::open(dir, &scope, qualys, jamf, config.remediation_hours)?;
    let background = tokio::spawn(Arc::clone(&api).schedule(stop.clone()));
    tracing::info!(address = %listener.local_addr()?, "Fleet SSH listener ready");
    ready()?;
    let result = ssh::serve_service(
        listener,
        key,
        ssh::Service {
            api: Arc::clone(&api),
            device: hash,
            admin,
        },
        stop,
    )
    .await;
    background.abort();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while api.importing() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    result
}

async fn doctor(dir: &Path) -> Result<()> {
    let config = Settings::load(dir)?;
    let key = settings::host_key(dir)?;
    password_hash(dir, SHARED_SECRET)?;
    password_hash(dir, ADMIN_SECRET)?;
    let qualys = create_qualys(dir, &config)?;
    let jamf = create_jamf(dir, &config)?;
    let cache_path = dir.join("fleet.sqlite3");
    println!("Configuration and secrets readable");
    println!(
        "SSH host fingerprint: {}",
        key.public_key().fingerprint(HashAlg::Sha256)
    );
    if cache_path.exists() {
        let cache = rusqlite::Connection::open_with_flags(
            cache_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let result: String = cache.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        ensure!(result == "ok", "SQLite quick check failed");
        println!("SQLite cache check passed");
    } else {
        println!("SQLite cache will be created on first start");
    }
    let (hosts, _) = qualys
        .hosts()
        .await
        .context("Qualys host-list validation failed")?;
    println!("Qualys host list readable ({} hosts)", hosts.len());
    if let Some(jamf) = jamf {
        let serial = hosts
            .iter()
            .filter_map(|host| jamf::serial_key(host.serial.as_deref()?))
            .next();
        if let Some(serial) = serial {
            let matched = jamf
                .inventory([serial].into())
                .await
                .context("Jamf Pro inventory validation failed")?;
            println!(
                "Jamf Pro inventory readable ({} matches for one sampled serial)",
                matched.len()
            );
        } else {
            println!("Jamf Pro inventory validation skipped (no usable Qualys serial)");
        }
    }
    Ok(())
}
