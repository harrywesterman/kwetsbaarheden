# Kwetsbaarheden

Kwetsbaarhedenserver haalt elke nacht de MacBooks en hun openstaande detecties op uit Qualys. Met kwetsbaarhedenbeheer.app beheren IT-beheerders de stand en schrijven ze oplossingen. kwetsbaarheden.app start bij aanmelding zonder venster, haalt dagelijks de stand van de eigen Mac op en meldt openstaande eigen acties.

De [bouwhandleiding](docs/kwetsbaarheden.md) bevat instructies voor macOS en Windows en screenshots met voorbeeldgegevens.

Bekijk beide apps lokaal met fictieve gegevens. De demo heeft geen Qualys-account of kwetsbaarhedenserver nodig.

~~~sh
./build-kwetsbaarheden.sh
open -n dist/kwetsbaarheden.app --args --demo
open -n dist/kwetsbaarheden.app --args --demo --demo-zero
open -n dist/kwetsbaarhedenbeheer.app --args --demo
~~~

## Downloads

Na een push naar `main` of een pull request naar `main` bouwt GitHub Actions de twee Mac-apps en de lokale server voor Apple Silicon, en de Windows-apps en -server voor x64.
[Actions](https://github.com/harrywesterman/kwetsbaarheden/actions) · [Releases](https://github.com/harrywesterman/kwetsbaarheden/releases)

Start **Bouw Kwetsbaarheden** handmatig op `main` om na een geslaagde build de installatiebestanden onder Releases te publiceren. Zie [GitHub-releases](docs/kwetsbaarheden.md#github-releases).

## Broncode

De drie programma’s worden als afzonderlijke executables gebouwd vanuit één Cargo-pakket. De map `server/` bevat ook de broncode van de Mac-apps.

| Onderdeel | Broncode |
| --- | --- |
| Kwetsbaarhedenserver | [Startpunt](server/src/main.rs) en [vlootimport en opslag](server/src/fleet.rs) |
| kwetsbaarheden.app | [Startpunt van de gebruikersapp](server/src/bin/kwetsbaarheden.rs) |
| kwetsbaarhedenbeheer.app | [Startpunt van de beheerapp](server/src/bin/kwetsbaarhedenbeheer.rs) |
| Gedeelde clientcode | [Interface en schermlogica](server/src/desktop/mod.rs), [Jamf en lokale cache](server/src/desktop/access.rs), [menubalk en meldingen](server/src/desktop/macos.m) |
| Verbinding | [Protocol](server/src/protocol.rs), [SSH-client](server/src/transport.rs) en [SSH-server](server/src/ssh.rs) |

Lees ook de [technische architectuur](docs/architecture.md) en de [serverdocumentatie](server/README.md).

## Testen

~~~sh
cargo test --locked --manifest-path server/Cargo.toml
cargo test --locked --features desktop --manifest-path server/Cargo.toml
~~~

De fixturetests gebruiken een lokale Qualys-testserver en SSH op loopback.
