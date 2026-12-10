fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos")
        || std::env::var_os("CARGO_FEATURE_DESKTOP").is_none()
    {
        return;
    }

    let bridge = "src/desktop/macos.m";
    println!("cargo:rerun-if-changed={bridge}");
    cc::Build::new()
        .file(bridge)
        .flag("-fobjc-arc")
        .flag("-Werror")
        .compile("kwetsbaarheden_macos");
    println!("cargo:rustc-link-lib=framework=AppKit");
    println!("cargo:rustc-link-lib=framework=UserNotifications");
}
