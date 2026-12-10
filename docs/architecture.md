# Architectuur van Kwetsbaarheden

Het Cargo-pakket bouwt een server en twee desktopapps voor macOS en Windows. De server verzamelt kwetsbaarheidsgegevens en bewaart de gepubliceerde stand in SQLite. De gebruikersapp toont de stand voor het eigen apparaat. De beheerapp toont de vloot en biedt een editor voor oplossingen.

| Onderdeel | Broncode |
| --- | --- |
| Server | [Startpunt](../server/src/main.rs) en [gegevensopslag](../server/src/fleet.rs) |
| Gebruikersapp | [Startpunt](../server/src/bin/kwetsbaarheden.rs) |
| Beheerapp | [Startpunt](../server/src/bin/kwetsbaarhedenbeheer.rs) |
| Gedeelde interface | [Desktopmodule](../server/src/desktop/mod.rs) |

In de [bouwhandleiding](kwetsbaarheden.md) staan de stappen om beide apps met voorbeeldgegevens uit te proberen.
