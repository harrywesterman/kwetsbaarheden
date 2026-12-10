# Kwetsbaarheden bouwen en uitproberen

## macOS

Gebruik Rust 1.89 of nieuwer, de Xcode Command Line Tools en macOS 13 of nieuwer. Bouw vanuit de hoofdmap van de repository.

~~~sh
./build-kwetsbaarheden.sh
open -n dist/kwetsbaarheden.app --args --demo
open -n dist/kwetsbaarhedenbeheer.app --args --demo
~~~

De demo gebruikt fictieve gegevens. Voeg bij de gebruikersapp `--demo-zero` toe voor een overzicht zonder openstaande acties. Gebruik `--light` of `--dark` om het thema te kiezen.

![Gebruikersapp met voorbeeldgegevens](screenshots/kwetsbaarheden.png)

![Beheerapp met voorbeeldgegevens](screenshots/kwetsbaarhedenbeheer.png)

## Windows

Gebruik Rust met de MSVC-toolchain, de C++ Build Tools en Bash, bijvoorbeeld via Git for Windows. Bouw vanuit de hoofdmap van de repository.

~~~sh
./build-kwetsbaarheden-windows.sh
cargo build --locked --release --manifest-path server/Cargo.toml --bin kwetsbaarhedenserver
~~~

De apps staan onder `dist/windows`. De server staat onder `server/target/release`.

## GitHub-releases

GitHub Actions bouwt de apps en server voor macOS op Apple Silicon en voor Windows x64. Start **Bouw Kwetsbaarheden** handmatig op `main` om na geslaagde tests en builds een release te publiceren. Gewone pushes en pull requests leveren tijdelijke buildbestanden op in **Artifacts**.

De macOS-apps zijn ad hoc ondertekend. De installatiepakketten en Windows-programma’s zijn ongetekend.
