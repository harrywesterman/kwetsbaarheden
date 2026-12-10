# Kwetsbaarhedenserver

Kwetsbaarhedenserver is een executable met een ingebouwde SSH-listener, Qualys-importplanner en SQLite. Hij draait als Windows-service of op de voorgrond voor een macOS-pilot. De server haalt de Qualys-gegevens op. De Mac-apps gebruiken de gepubliceerde stand.

[Bouwhandleiding voor macOS en Windows](../docs/kwetsbaarheden.md)

## Bouwen en testen

Voer de opdrachten vanuit de hoofdmap van de repository uit. De Windows-build gebruikt Rust en de MSVC C++-buildtools. Op macOS bouwt `./build-kwetsbaarheden.sh` ook de twee Mac-apps en de installatiepakketten.

~~~sh
cargo build --locked --release --manifest-path server/Cargo.toml --bin kwetsbaarhedenserver
cargo fmt --check --manifest-path server/Cargo.toml
cargo clippy --locked --all-targets --manifest-path server/Cargo.toml -- -D warnings
cargo test --locked --manifest-path server/Cargo.toml
~~~

Het serverresultaat staat in `server/target/release` en krijgt op Windows de extensie `.exe`. Voor de desktopcode op macOS kun je Clippy en de tests ook draaien met `--features desktop`.

De tests gebruiken fictieve antwoorden van Qualys en Jamf Pro, een tijdelijke SQLite-database en SSH op loopback. Ze controleren onder meer tagbehoud bij paginering, Jamf-verrijking op serienummer, de publicatie van een vlootstand, ontbrekende KnowledgeBase-details, behoud van oplossingen, rolgrenzen en leesverzoeken zonder Qualys-verkeer.
