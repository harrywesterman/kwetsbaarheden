use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    process::Command,
    ptr,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::sync::watch;
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

const SERVICE_NAME: &str = "Kwetsbaarhedenserver";
const ACCOUNT: &str = r"NT SERVICE\Kwetsbaarhedenserver";
static SERVICE_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn install(dir: &Path) -> Result<()> {
    let config = crate::settings::Settings::load(dir)?;
    crate::settings::host_key(dir)?;
    crate::password_hash(dir, crate::settings::SHARED_SECRET)?;
    crate::password_hash(dir, crate::settings::ADMIN_SECRET)?;
    crate::settings::read_secret(dir, crate::settings::QUALYS_PASSWORD)?;
    if config.jamf_pro().is_some() {
        crate::settings::read_secret(dir, crate::settings::JAMF_CLIENT_SECRET)?;
    }
    let scm = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "Kwetsbaarhedenserver".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec![
            "--data-dir".into(),
            dir.as_os_str().to_owned(),
            "service".into(),
        ],
        dependencies: Vec::new(),
        account_name: Some(ACCOUNT.into()),
        account_password: None,
    };
    let service = scm.create_service(&info, ServiceAccess::DELETE)?;
    if let Err(error) = icacls(
        dir,
        &["/grant:r", r"NT SERVICE\Kwetsbaarhedenserver:(OI)(CI)M"],
    ) {
        let _ = service.delete();
        return Err(error).context("Could not grant the service account access");
    }
    println!(
        "Service Kwetsbaarhedenserver registered. Start it with Start-Service Kwetsbaarhedenserver."
    );
    Ok(())
}

pub fn set_initial_acl(dir: &Path) -> Result<()> {
    icacls(
        dir,
        &[
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
    )
}

fn icacls(dir: &Path, args: &[&str]) -> Result<()> {
    let system_root = std::env::var_os("SystemRoot").context("Windows SystemRoot not found")?;
    let program = PathBuf::from(system_root)
        .join("System32")
        .join("icacls.exe");
    let status = Command::new(program).arg(dir).args(args).status()?;
    ensure!(status.success(), "Windows ACL configuration failed");
    Ok(())
}

pub fn dpapi(input: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // DPAPI borrows the input and allocates a separate output with LocalAlloc.
    let success = unsafe {
        if protect {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if success == 0 {
        return Err(std::io::Error::last_os_error()).context("Windows DPAPI failed");
    }
    if output.pbData.is_null() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    // The returned allocation is valid for cbData bytes until LocalFree.
    let data = unsafe {
        let out = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let data = Zeroizing::new(out.to_vec());
        out.zeroize();
        LocalFree(output.pbData.cast());
        data
    };
    Ok(data)
}

define_windows_service!(ffi_service_main, service_main);

pub fn dispatch(dir: PathBuf) -> Result<()> {
    SERVICE_DIR
        .set(dir)
        .map_err(|_| anyhow::anyhow!("Service directory already configured"))?;
    Ok(service_dispatcher::start(SERVICE_NAME, ffi_service_main)?)
}

fn service_main(_: Vec<OsString>) {
    if let Err(error) = service_loop() {
        tracing::error!(%error, "Kwetsbaarhedenserver service failed");
    }
}

fn status(state: ServiceState, exit: u32) -> ServiceStatus {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: u32::from(pending),
        wait_hint: if pending {
            Duration::from_secs(20)
        } else {
            Duration::ZERO
        },
        process_id: None,
    }
}

fn service_loop() -> Result<()> {
    let dir = SERVICE_DIR
        .get()
        .context("Service data directory unavailable")?;
    let (stop, receiver) = watch::channel(false);
    let status_handle =
        service_control_handler::register(SERVICE_NAME, move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
    status_handle.set_service_status(status(ServiceState::StartPending, 0))?;
    let result = (|| -> Result<()> {
        let log = dir.join("service.log");
        if fs::metadata(&log).is_ok_and(|metadata| metadata.len() >= 8 * 1024 * 1024) {
            let previous = dir.join("service.previous.log");
            if previous.exists() {
                fs::remove_file(&previous)?;
            }
            fs::rename(&log, previous)?;
        }
        let output = OpenOptions::new().create(true).append(true).open(log)?;
        tracing_subscriber::fmt()
            .with_target(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(Mutex::new(output))
            .init();
        let runtime = crate::runtime()?;
        let result = runtime.block_on(async {
            let mut stop_notification = receiver.clone();
            let notify = tokio::spawn(async move {
                let _ = stop_notification.changed().await;
                let _ = status_handle.set_service_status(status(ServiceState::StopPending, 0));
            });
            let result = crate::run(dir, receiver, || {
                Ok(status_handle.set_service_status(status(ServiceState::Running, 0))?)
            })
            .await;
            notify.abort();
            result
        });
        runtime.shutdown_timeout(Duration::from_secs(3));
        result
    })();
    status_handle.set_service_status(status(
        ServiceState::Stopped,
        if result.is_ok() { 0 } else { 1067 },
    ))?;
    result
}
