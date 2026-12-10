#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

target="${KWETSBAARHEDEN_TARGET:-x86_64-pc-windows-msvc}"
profile=release
cargo_profile=release
dir=release
if [[ "${1:-}" == "--debug" ]]; then
    profile=debug
    cargo_profile=dev
    dir=debug
fi

build="$PWD/server/target"
MACOSX_DEPLOYMENT_TARGET=13.0 "${CARGO:-cargo}" build --locked --manifest-path server/Cargo.toml \
    --target "$target" --features desktop --bins --profile "$cargo_profile"

dist="dist/windows"
mkdir -p "$dist"
for name in kwetsbaarheden kwetsbaarhedenbeheer; do
    cp "$build/$target/$dir/$name.exe" "$dist/$name.exe"
done
echo "Windows-apps gebouwd in $dist/"
