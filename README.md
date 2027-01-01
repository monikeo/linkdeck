# LinkDeck

Wi-Fi, Bluetooth, USB, Ethernet, sound, traffic and blocking in one place on Windows. LinkDeck shows what is really connected, says in one sentence why something fails, and fixes what an app can fix.

![The Devices screen](docs/screenshots/devices-details-dark.png)

> **Early version.** It has been tested on one Windows 11 PC, and the release files are not signed yet. See [what is not tested](#what-is-not-tested-yet).

## What it does

- **One list of everything connected**, with every detail Windows knows about each device: standard, signal, speed, security, addresses, battery, driver, port, hardware ID.
- **Wi-Fi:** connect, join, order of networks, access points and channels, and a low-latency mode that stops background scans while you play or call.
- **Bluetooth:** pair, connect, battery, who may connect by itself, and good sound during calls.
- **USB:** safe eject that names the program in the way, and a warning when a fast device sits in a slow port.
- **Ethernet:** addresses, a warning for slow links, and settings per network that go back by themselves if they cut the connection.
- **Traffic:** what each program sends and receives now and in the last 30 days, with a warning for unsigned newcomers.
- **Blocking:** programs, addresses and websites, and whatever else you choose: ads and trackers, adult sites (18+), gambling sites, social media, scam and malware sites, and pages without encryption (HTTP). Safe search and a limit for YouTube are there too. Each has its own switch and is off at first, and your own exceptions always win. When LinkDeck stops a page without encryption, a notice says so and has a button to allow that website.
- **Updates:** LinkDeck looks for a new version when you ask, or every day if you want that, and installs it after a click.
- **Health:** faults with their cause and a Fix button, a journal of driver changes, and undo.
- **Repairs itself:** website blocking that another program switched off comes back, and so does LinkDeck after a crash.
- **Displays, mobile data, cameras, NFC, USB4 and card readers** are listed with their details.

Everything works from the window, from the flyout beside the clock (Win + Shift + K), and from the command line:

```powershell
ld status
```

```powershell
ld info wifi
```

`ld help` lists all commands. Add `--json` for scripts.

## Install

You need Windows 10 21H2 or later, or Windows 11, and the [Windows App Runtime](https://learn.microsoft.com/windows/apps/windows-app-sdk/downloads) 2.x.

1. Download the ZIP file for your PC from [Releases](https://github.com/monikeo/linkdeck/releases): `x64` for most PCs, `arm64` for a PC with an ARM processor. Unpack it.
2. Open a terminal with administrator rights in the unpacked folder, and run:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

A portable copy needs no administrator and changes nothing else. Blocking, traffic per program and repairs that need the two services do not work in it.

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1 -Portable C:\Tools\LinkDeck
```

The files are not signed yet, so Windows may warn about them. `SHA256SUMS.txt` in each release holds their checksums, and `gh attestation verify FILE --repo monikeo/linkdeck` shows that GitHub built a file from this source. You can also [build LinkDeck yourself](docs/building.md). The script is then `scripts\install.ps1`.

To remove LinkDeck, use "Installed apps" in Windows. Your name servers, addresses and firewall rules are then as before.

The command is called `ld`. If you also have a compiler that brings a linker with that name, the one that comes first in your PATH runs.

## What it cannot fix

- **Bugs in a driver or in a headset.** LinkDeck finds the cause, avoids it where it can, and otherwise says so. It can go back only to a driver that is still on the PC.
- **Music and microphone together on classic Bluetooth.** The connection has no room for both in good quality. Use another microphone, or an LE Audio headset.
- **Connecting keyboards, mice and controllers from the PC.** They start the connection themselves, so LinkDeck asks you to wake them.
- **Full-screen casting from an app.** Windows has no supported way, so LinkDeck opens the cast panel.
- **The network list without location access.** Windows 11 24H2 and later refuses it. LinkDeck then shows saved networks and the current connection.
- **Lookups that go around it.** Website blocking rests while a VPN is on, and a program with its own encrypted lookups does not see it. "Ways around blocking" refuses the names of the known encrypted name servers, but not a server that a program reaches by its address.
- **One website at an address that it shares.** Windows' filter knows addresses and not names. If you let a website open without encryption, other websites at the same address open too.
- **Ads that come from the same address as the page,** such as those in YouTube videos. Only an extension in the browser can remove them.
- **A lock for children.** Whoever uses your Windows account can switch every kind of blocking off again.
- **Asking before a program's first connection, or slowing down downloads.** Both need a kernel driver.

## Speed

Measured on 30 December 2026 with the release build, 50 made-up devices, and a laptop with a Core i7-12700H, a 60 Hz display and Windows 11. "Calm" means that other programs kept the processor about 20% busy, and "busy" means 60 to 95%. On the busy PC, LinkDeck ran with raised priority for the window figures.

| | Goal | Measured |
|---|---|---|
| Flyout opens | 80 ms | Calm: 34 ms in the middle, 35 ms at worst, 15 times (1 January 2027). Busy: 50 and 71 ms, 20 times |
| Flyout opens for the first time | 500 ms | Calm: 385 and 434 ms in the middle, 467 ms at worst, 5 times each (1 January 2027). Two days earlier the slowest of 12 took **721 ms**. Busy: **683** and **732 ms**, 9 times |
| Memory in use, flyout | 60 MB | 8 to 10 MB, 18 MB after scrolling and searching, 5 to 8 MB while hidden |
| Memory in use, large window | 60 MB | 32 to 47 MB |
| Work of a hidden window | none | 0 ms in 8 seconds |
| Answer time while scrolling, 20 changes a second | 16.7 ms | Calm: 0.6 ms for 99 of 100, 0 of 388 later than one frame (1 January 2027). Busy: 8.5 ms, 1 of 383 |
| Background program, memory (1 January 2027) | 10 MB | 4.4 to 8 MB |
| Background program, processor while idle (1 January 2027) | 0.02% | 0 to 0.002%, with 9 to 106 wake-ups a minute, depending on what Windows reports |
| Guard, while it counts traffic and answers lookups | none | 5.3 to 5.5 MB of memory, 31 to 47 ms of processor time in 10 seconds |
| Website lookup through the guard | none | A new name costs 0.4 ms on top of the name server's own time. A repeated one takes 0.14 ms |
| Website lookup while the first name server is silent | none | 0.3 seconds for the first three, then as usual |
| Website lookup with all lists on, 892,470 names (1 January 2027) | none | 0.02 to 0.03 ms for a refused name |
| Guard with all lists on (1 January 2027) | none | 9 to 10 MB of memory. At rest it wakes up 3 times a minute. The lists are ready 0.3 to 0.8 seconds after a start |

Windows also sets aside more memory than is in use: 80 MB for the flyout and 108 MB for the large window. The first start meets its goal on a calm PC and misses it on a busy one, because most of that time goes into loading the toolkit. LinkDeck gets the flyout ready as soon as the pointer reaches its icon beside the clock, so a click often finds it ready. After signing in, the first press of Win + Shift + K has to wait.

`tools\measure-window.ps1` and `tools\measure-idle.ps1` repeat these measurements.

## Windows settings it was tested with

Display scaling at 100, 150 and 200%, text size at 200%, a contrast theme, and animations on and off. Scaling, text size, contrast and animations were each changed while a window was open, and it followed at once.

## What is not tested yet

- Windows 10, ARM64 PCs, and more than one model of Wi-Fi and Bluetooth radio
- An Ethernet cable, a mobile data modem, NFC, a USB4 device and a wireless display: the test PC has none of them
- The release files in daily use. GitHub builds them with Microsoft's compiler tools, and most tests described here used a build made with the GNU ones. Version 0.2.0 from the release page was installed on the test PC on 1 January 2027: website blocking, the window and the search for updates worked
- The two services over a longer time. Website blocking with a public list of 259,427 names has run on the test PC since 31 December 2026. Installing, updating, counting traffic per program, blocking programs, addresses and websites, crashes of the guard, and uninstalling were tried for a few minutes each time
- Bringing website blocking back while the guard runs. After its start it was seen on the test PC. That the guard hears of such a change while it runs is only covered by an automatic test
- The rule about pages without encryption together with a program other than NordVPN's Threat Protection that takes over web traffic. With that one it stopped such pages in Chrome, Edge and Brave. The notice came after two seconds, and its button opened the website in all three. Firefox did not show the page either, but its message was not seen
- The same rule on a change of network. It leaves out the networks this PC is part of, so a router's own page opens even if it has a public address. That worked on one Wi-Fi network. Renewing the rule on another one, and devices with public IPv6 addresses, were not tried
- Traffic per program while such a program is active. The browsers' traffic then most likely counts for that program
- That a blocked program gets no connection from outside either. The filters for it are new
- Opening the line to Windows' Wi-Fi service again after that service restarts, a Bluetooth stick that is plugged in or pulled out, and Wi-Fi that makes room for a cable. The decisions behind them have automatic tests where possible
- The lists of ads, adult sites and ways around, safe search and the YouTube limit in daily use. In the installed copy they worked for half a minute on 1 January 2027
- Whether Firefox gives up its own encrypted lookups when "Ways around blocking" is on
- Installing an update from the window. The signature, the check of the files and the exchange of a running program have automatic tests. Version 0.2.0 is the first one that can do it, so the whole way can only be tried with the version after it
- The list of social media in an installed copy, and the one of gambling sites for longer than half a minute
- The Mica background, because the test PC has transparency effects turned off
- Seven days without a restart

If you try one of these, the [hardware form](.github/ISSUE_TEMPLATE/hardware.yml) is the place to say how it went.

## The project

- [How to build and change it](CONTRIBUTING.md)
- [The look of the window](docs/design-guide.md) and [all screens](docs/screenshots)
- [Decisions, and what is not built yet](docs/decisions.md)
- [Report a security hole](SECURITY.md)
- [Code signing, privacy and the name](docs/policies.md)

## License

[GPL-3.0-only](LICENSE), with an [additional permission](LICENSE-EXCEPTION.md) for the Windows App SDK runtime. The block lists come from [HaGeZi](https://github.com/hagezi/dns-blocklists) (GPL-3.0) and the [Spamhaus DROP list](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), and are downloaded only when you switch them on.
