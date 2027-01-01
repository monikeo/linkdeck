# Building LinkDeck

## The usual way

1. Install Rust 1.95 or later from [rustup.rs](https://rustup.rs) and accept its offer to install Visual Studio's C++ build tools.
2. Build and test:

```powershell
cargo test --workspace --features ld-store/bundled
```

`bundled` compiles SQLite into the programs. Releases use it, because the copy in Windows 10 is too old.

The window needs the [Windows App Runtime](https://learn.microsoft.com/windows/apps/windows-app-sdk/downloads) 2.x. Many Windows 11 PCs have it already.

## Without Visual Studio

With the `x86_64-pc-windows-gnu` toolchain, one script prepares everything else. It builds a small helper from [tools/gnu-dlltool.rs](../tools/gnu-dlltool.rs), links against the SQLite that Windows ships, and writes a git-ignored `.cargo\config.toml`.

```powershell
powershell -ExecutionPolicy Bypass -File tools\setup-dev.ps1
```

```powershell
cargo test --workspace
```

## Try the window without touching your PC

The made-up agent answers like the real one, and whatever you click only changes its own invented devices. Quit LinkDeck first, because both use the same pipe.

```powershell
cargo run -p ld-ui --example stage -- normal
```

Then start the window in a second terminal:

```powershell
cargo run -p ld-ui
```

Other scenes: `many`, `faults`, `empty`, `loading`, `off`, `private` and `broken`.

## Try the real agent on test data

`LINKDECK_DATA` keeps the database and settings away from your own.

```powershell
$env:LINKDECK_DATA = "$env:TEMP\linkdeck-test"; cargo run -p ld-agent
```

One test needs an administrator and is skipped otherwise: `cargo test -p ld-win --test admin -- --ignored --nocapture`. It checks that every byte of the traffic recording is counted, and it ends the recording of a guard that runs on the same PC.

Without the two services, LinkDeck says so whenever an action needs them. Installing the services needs an administrator: see [scripts/install.ps1](../scripts/install.ps1).

## Make a release

1. Once: `scripts\sign-release.ps1 -NewKey` makes the key for updates on your PC and prints its public half. Put that into `KEY` in [update.rs](../crates/ld-core/src/update.rs).
2. Raise the version in `Cargo.toml`, and make and push a tag such as `v0.2.0` from your own clone. GitHub builds the files and makes a draft.
3. In the same clone, `scripts\sign-release.ps1 v0.2.0` checks that the draft was built from your tag, and signs its list of checksums.
4. Publish the draft. Without step 3, LinkDeck tells people about the version and opens its page, but does not install it.

To try updates with a key of your own, build with the public half in `LINKDECK_UPDATE_KEY`.

## Tools

| Script | What it does |
|---|---|
| `tools\shoot-window.ps1` | Takes pictures of the screens at given sizes, without taking the focus |
| `tools\audit-window.ps1` | Checks that every control has a name of its own and that nothing is cut off |
| `tools\measure-window.ps1` | Start, opening, memory and smoothness of the window |
| `tools\measure-idle.ps1` | Memory, CPU and wake-ups of the agent |
| `cargo run --release -p ld-store --example hotpaths` | Database queries, block lists and state updates |
