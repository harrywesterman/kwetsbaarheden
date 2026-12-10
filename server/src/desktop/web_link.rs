use std::io;

use url::Url;

pub async fn open(link: String) -> Result<(), String> {
    let url = Url::parse(link.trim())
        .ok()
        .filter(|url| matches!(url.scheme(), "https" | "http") && url.has_host())
        .ok_or("Gebruik een geldig webadres met https:// of http://.")?;

    tokio::task::spawn_blocking(move || open_in_browser(url))
        .await
        .map_err(io::Error::other)
        .and_then(|result| result)
        .map_err(|error| format!("De link kon niet worden geopend ({error})."))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn open_in_browser(url: Url) -> io::Result<()> {
    let opener = if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "xdg-open"
    };
    let status = std::process::Command::new(opener)
        .arg(url.as_str())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(status.to_string()))
    }
}

#[cfg(target_os = "windows")]
fn open_in_browser(url: Url) -> io::Result<()> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        System::Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
        },
        UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
    };

    let address: Vec<_> = url.as_str().encode_utf16().chain([0]).collect();
    // ShellExecute can invoke COM handlers. The address stays alive for the call.
    let status = unsafe {
        let initialized = CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        if initialized < 0 {
            return Err(io::Error::other(format!("COM-fout {initialized:#x}")));
        }
        let result = ShellExecuteW(
            null_mut(),
            null(),
            address.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        );
        CoUninitialize();
        result as isize
    };
    if status > 32 {
        Ok(())
    } else {
        Err(io::Error::other(format!("Windows Shell-fout {status}")))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn open_in_browser(_: Url) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Geen browser beschikbaar op dit platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn solution_links_require_an_absolute_web_address() {
        for link in [
            "file:///tmp/voorbeeld",
            "mailto:voorbeeld@example.com",
            "javascript:void(0)",
            "screenshot:1",
            "/relatief",
        ] {
            assert_eq!(
                open(link.into()).await,
                Err("Gebruik een geldig webadres met https:// of http://.".into())
            );
        }
    }
}
