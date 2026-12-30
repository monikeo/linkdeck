# Contributing to LinkDeck

## Build it

You need Windows 10 or 11, [Rust](https://rustup.rs) 1.95 or later, and Visual Studio's C++ build tools.

```powershell
cargo test --workspace --features ld-store/bundled
```

```powershell
cargo build --release --workspace --features ld-store/bundled
```

No Visual Studio? [docs/building.md](docs/building.md) shows how to build without it, and how to try the window with a made-up agent that changes nothing on your PC.

The rules and the state live in `ld-core`, which has no Windows code. On Linux or macOS, `cargo test -p ld-core -p ld-ipc` is enough to help there.

## Find your way

| Crate | What it holds |
|---|---|
| `ld-core` | State, events, repair rules, texts. No Windows calls. |
| `ld-ipc` | The messages between the programs |
| `ld-win` | Every Windows call, and all `unsafe` code |
| `ld-store` | Database and settings |
| `ld-agent` | The background program with the tray icon. It owns the state. |
| `ld-broker` | A service with ten fixed administrator actions |
| `ld-guard` | A service that counts traffic and refuses names on block lists |
| `ld-ui` | The window. It shows state and sends commands, and decides nothing. |
| `ld-cli` | The `ld` command |
| `ld-res` | Icon, version details and manifest of the programs |

[docs/decisions.md](docs/decisions.md) says why things are the way they are. [docs/design-guide.md](docs/design-guide.md) covers the look of the window.

## Rules for a change

- `cargo test` and `cargo clippy` pass, and new behaviour has a test.
- `unsafe` stays inside `ld-win`, with a comment that says why it is sound.
- A new dependency needs a stated reason. CI checks its license and its known holes.
- A new repair rule needs a recorded fault, a test and a working undo.
- Nothing polls. Use a notification from Windows, or read when somebody looks.
- A message to the user says what happened and what to do next, in plain words.
- `ld-core` needs one review. `ld-win` and `ld-broker` need two, one of them from a maintainer.

## Sign off your commits

Add `Signed-off-by: Your Name <you@example.com>` to each commit (`git commit -s`). With it you confirm the [Developer Certificate of Origin](https://developercertificate.org), and that your change may be shared under GPL-3.0-only with the permission in [LICENSE-EXCEPTION.md](LICENSE-EXCEPTION.md). You keep your copyright.

## Report a fault

Use the fault form and attach the output of `ld report`. It replaces names and addresses by codes. Read it before you post it.

Security holes go through [SECURITY.md](SECURITY.md), not through a public ticket.
