# Werken aan Kwetsbaarheden

Kwetsbaarhedenserver leest de Qualys VM API en publiceert de vlootstand in SQLite. kwetsbaarheden.app toont de stand van de eigen Mac. kwetsbaarhedenbeheer.app geeft beheerders toegang tot de vloot, oplossingen en importstatus. De beide apps (macOS- en Windows-variant) staan in hetzelfde Cargo-pakket als de server.

## Waar je begint

| Taak | Lees eerst |
| --- | --- |
| Bouwen of lokaal testen | [README](README.md) en [Bouwhandleiding](docs/kwetsbaarheden.md) |
| Gegevensstroom en SSH | [Architectuur](docs/architecture.md), [Protocol](server/src/protocol.rs), [Clienttransport](server/src/transport.rs) en [SSH-server](server/src/ssh.rs) |
| Jamf, cache en Mac-identiteit | [Clienttoegang](server/src/desktop/access.rs) |
| Schermen, filter en menubalk | [Mac-apps](server/src/desktop/mod.rs) en [macOS-integratie](server/src/desktop/macos.m) |
| Qualys en publicatie | [Serverhandleiding](server/README.md), [Qualys-adapter](server/src/qualys.rs) en [Vlootimport](server/src/fleet.rs) |

## Gedrag om te behouden

- Begrens de import tot één Qualys-tag. Behoud origin en tag bij paginering. Gebruik host-ID voor detecties en QID voor KnowledgeBase.
- Publiceer volledige standen in één transactie. Houd de vorige stand beschikbaar bij een fout of te beoordelen kandidaat. Houd lege lijsten, verouderde gegevens en fouten herkenbaar.
- Lees clientinstellingen uitsluitend uit afgedwongen voorkeuren en controleer de SSH-hostvingerafdruk vóór authenticatie. Houd de rollen gescheiden. Gebruik fictieve waarden in voorbeelden en fixtures.

## Verificatie

Gebruik `cargo test --locked --manifest-path server/Cargo.toml` en bouw op macOS met `./build-kwetsbaarheden.sh`. Draai bij desktopwijzigingen ook de tests met `--features desktop` en controleer de demo’s. Rapporteer lokale build, fixturetests en live resultaten als afzonderlijke controles.
