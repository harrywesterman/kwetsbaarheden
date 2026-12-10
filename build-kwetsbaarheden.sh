#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

profile=release
cargo_profile=release
if [[ "$#" == 1 && "$1" == --debug ]]; then
    profile=debug
    cargo_profile=dev
elif [[ "$#" != 0 ]]; then
    echo "Gebruik: $0 [--debug]" >&2
    exit 2
fi

if [[ -n "${KWETSBAARHEDEN_VERSION:-}${KWETSBAARHEDEN_BUILD_NUMBER:-}" ]]; then
    if [[ ! "${KWETSBAARHEDEN_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ||
          ! "${KWETSBAARHEDEN_BUILD_NUMBER:-}" =~ ^[1-9][0-9]*$ ]]; then
        echo "Geef een versie MAJOR.MINOR.PATCH en een positief buildnummer op." >&2
        exit 2
    fi
fi

build="$PWD/server/target"
MACOSX_DEPLOYMENT_TARGET=13.0 "${CARGO:-cargo}" build --locked --manifest-path server/Cargo.toml \
    --target-dir "$build" --features desktop --bins --profile "$cargo_profile"
mkdir -p dist
stage="$(mktemp -d "$PWD/dist/.kwetsbaarheden-build.XXXXXX")"
trap 'find "$stage" -depth -delete' EXIT

make_app() {
    local name="$1"
    local app="$stage/$name.app"
    local version=0.1.1 build_number=2
    if [[ "$name" == kwetsbaarheden ]]; then
        version=0.1.2
        build_number=3
    fi
    version="${KWETSBAARHEDEN_VERSION:-$version}"
    build_number="${KWETSBAARHEDEN_BUILD_NUMBER:-$build_number}"
    mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
    cp "$build/$profile/$name" "$app/Contents/MacOS/$name"
    cp "Resources/$name.icns" "$app/Contents/Resources/$name.icns"
    cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>$name</string>
<key>CFBundleDisplayName</key><string>$name</string>
<key>CFBundleIdentifier</key><string>io.github.harrywesterman.$name</string>
<key>CFBundleExecutable</key><string>$name</string>
<key>CFBundleIconFile</key><string>$name.icns</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$build_number</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
    codesign --force --sign - "$app"
    codesign --verify --strict "$app"
    if [[ "$name" == kwetsbaarheden ]]; then
        local payload="$stage/payload"
        local components="$stage/components.plist"
        mkdir -p "$payload/Applications" "$payload/Library/LaunchAgents"
        ditto "$app" "$payload/Applications/$name.app"
        install -m 0644 Resources/io.github.harrywesterman.kwetsbaarheden.agent.plist "$payload/Library/LaunchAgents/"
        pkgbuild --analyze --root "$payload" "$components"
        plutil -replace 0.BundleIsRelocatable -bool NO "$components"
        pkgbuild --root "$payload" --component-plist "$components" --install-location / \
            --identifier "io.github.harrywesterman.$name.pkg" --version "$build_number" "$stage/$name.pkg"
    else
        pkgbuild --component "$app" --install-location /Applications \
            --identifier "io.github.harrywesterman.$name.pkg" --version "$build_number" "$stage/$name.pkg"
    fi
    if [[ -d "dist/$name.app" ]]; then
        mv "dist/$name.app" "$stage/$name-previous.app"
    fi
    if ! mv "$app" "dist/$name.app"; then
        if [[ -d "$stage/$name-previous.app" ]]; then
            if ! mv "$stage/$name-previous.app" "dist/$name.app"; then
                trap - EXIT
                echo "De vorige app staat in $stage/$name-previous.app" >&2
            fi
        fi
        return 1
    fi
    mv "$stage/$name.pkg" "dist/$name.pkg"
}

make_app kwetsbaarheden
make_app kwetsbaarhedenbeheer
cp "$build/$profile/kwetsbaarhedenserver" "$stage/kwetsbaarhedenserver"
codesign --force --sign - "$stage/kwetsbaarhedenserver"
mv "$stage/kwetsbaarhedenserver" dist/kwetsbaarhedenserver
