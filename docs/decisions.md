# Decisions after the design

Where the program differs from the design document, or fills a gap in it. One short record each: what, and why. New ones go at the end.

## Approved by the owner

1. **No Wi-Fi sample every minute.** Connects and drops are recorded when they happen (table `link_span`), and the signal is read only while a screen shows it. The design asked for a sample each minute, and also for no regular wake-ups. Both together are not possible.
2. **Four more messages:** "this changed", "stop updates", "fix this exact fault" and "undo this action". Without them the window would have to ask again and again.
3. **The flyout is a small Windows helper in `ld-win`.** The toolkit cannot hide a window, place it beside the clock, or report high contrast and text size.
4. **`windows-reactor` stays,** with a cold start of about 680 ms instead of 500 ms. The delay is in the toolkit. Resting the pointer on the tray icon already prepares the window.
5. **Every detail of a device, and more kinds of hardware.** Displays, wireless displays, mobile data, cameras, controllers, NFC, USB4, card readers and sign-in sensors are listed and can be looked into, but not changed. `Command::Details` reads them only when somebody opens them.

## Security and services

6. **The guard's failure command asks the broker.** Windows runs that command under the guard's own limited account, which may not change name servers. So it runs `ld-broker.exe ask-restore`.
7. **The services install only from Program Files.** Anywhere else, another program could swap the files and gain system rights.
8. **Saved values of the broker are in `HKLM\SOFTWARE\LinkDeck`,** which only administrators can change.
9. **A fixed IPv4 address is set through `netsh`,** and name servers through `SetInterfaceDnsSettings`. New address settings go back by themselves after 20 seconds without an answer.
10. **"Allow for 10 minutes" is for websites only.** For programs and addresses, "Pause all blocking" does that job.
11. **When an encrypted name lookup fails, the guard answers "server failure"** and never falls back to an open lookup.
12. **The list of known bad networks needs the guard,** because the guard downloads it.

## Windows

13. **`ld-ui` and `ld-cli` also use `ld-win`.** They need the pipe, the clock and the password prompt, and `unsafe` code is allowed only there.
14. **SQLite comes from Windows while developing and is compiled in for releases** (feature `bundled`). Windows 10's own copy is too old.
15. **The structure for real-time Wi-Fi quality is typed from Microsoft's documentation,** because the `windows` crate has no binding. The program checks the length that Windows returns before it reads a value.
16. **A cable is noticed through address and connectivity notices only.** Windows also reports every small change of the Wi-Fi speed, and that caused 2,350 wake-ups a minute.
17. **Changes of the default speaker are watched only while a window is open.**
18. **A Bluetooth LE device counts as disconnected while the radio is off,** although Windows still calls it connected.
19. **The deadline for connecting over Bluetooth or Wi-Fi is 14 seconds, not 10.** A slow device then still gets its turn before the message says that it failed.
20. **"Eject" appears only for storage and for devices that do not say they may be pulled at any time.**
21. **Program paths come from `NtQuerySystemInformation`,** so programs of other users have a name too.
22. **Starting with Windows is a normal entry that Task Manager shows,** not a logon task. The window and `ld` start the agent again when it is missing.

## Programs

23. **The crate `ld-res`** writes the icon, version details and manifest itself. That avoids a resource compiler and one more dependency.
24. **Search is in the flyout, and Devices has its own filter.** One box for both would mix commands with names.
25. **In the flyout the search box comes first for the keyboard.** A key pressed while it opened could otherwise switch Wi-Fi off.
26. **`ld undo NUMBER`** takes back one entry of the action list, and `ld journal actions` shows the numbers.
27. **The window ends when the agent ends.** It does not start an agent that the user has just closed.
28. **More tables:** `secret`, `known_app` and `net_profile`. Codes in reports are made with a keyed hash and a key that never leaves the PC.

## The first picture

29. **The flyout shows itself when the toolkit's compositor reports that its first frame is processed** (`RequestCommitAsync`). That happens 100 to 145 ms after the toolkit says that the frame is made, and in between the window would be black. `windows-reactor` does not offer the call, so `ld-win` makes it with the interface from the toolkit's metadata. Without an answer within 600 ms the window is shown as it is.

## Display scaling and wide windows

30. **`ld-win` sets the smallest window size, not the toolkit.** `windows-reactor` works the size out in pixels when the window opens. After a change from 200 to 100% scaling, the window could not be made as small as before, and it came back 973 high instead of 800.
31. **The page sits in a border inside the scroll viewer.** Directly inside, the toolkit placed a page of limited width by the width of its content. In a window 1440 wide every screen started somewhere else, and two lists on Settings were cut off.

## Staying up, and leaving nothing behind

32. **COM is asked for once for the whole program** (`CoIncrementMTAUsage`), not by each thread. Windows unloads its libraries when the last thread that asked ends, and the `windows` crate then still points into them. That crashed the guard's tests in 2 of 6 runs. The agent crashed once with the same error code, most likely for the same reason. `crates/ld-win/tests/threads.rs` repeats the situation in a process of its own.
33. **The uninstaller also deletes the guard's folder** in the profile of the account it runs under. It holds downloaded lists and a copy of the settings. The person's own history and settings stay, unless `-DeleteData` is given.

34. **The uninstaller ends the traffic recording itself.** Windows keeps such a recording running when the program behind it crashes. After a guard that had crashed three times, it was the one thing an uninstall left behind on the test PC.
35. **Every block rule knows which installation made it** (`origin` in the table, a number under `HKLM\SOFTWARE\LinkDeck`). An uninstall removes the rules from Windows, but the person's list stays with their data. Without the number, the next installation would show blocks that do not exist. Now it drops those rules from the list and says so once. Websites stay, because the guard gets them from the list.

## Counting traffic

36. **The numbers are fetched when somebody looks.** Windows hands them over in bursts about once a second, so a steady 650 kB/s was shown as anything from 350 to 1,090. The guard now asks for them right before it answers. The history does the same: it was up to an hour old before. A fixed wait was not enough, because the newest 70 to 170 kB were still missing. So the guard puts a mark into the recording, a message to itself that never leaves the PC, and answers when the mark comes out again. That took 25 to 105 ms in 80 tries, and not one byte was missing.
37. **Traffic from the PC to its own address does not count.** It never reaches the network. Before, 10 MB inside the PC appeared as 10 MB sent and 10 MB received.
38. **The guard also starts with Windows when it only counts traffic.** The design lets it run whenever one of its two halves is on. It used to do so only for website blocking.

## Blocking websites

39. **The broker empties the name cache of Windows.** Without administrator rights, Windows reports success and keeps every entry. A site that was just visited then stayed open after it was blocked, for as long as Windows remembered its address. This is part of the broker's existing "adapter" action, so the broker still accepts ten actions. It needs no question, because it can do no harm. A portable copy has no broker, so there the repair step "Clear the name cache" says that it needs the installed version.
40. **A listed site that is let through is remembered for ten seconds only.** During a pause, behind a VPN or on a sign-in page, the guard shortens the life of the answer. Otherwise the site would stay open long after the pause. Browsers have a small memory of their own, which LinkDeck cannot empty.
41. **LinkDeck's questions stay open for two minutes,** as long as Windows' own administrator prompt. They do not take the focus, and 60 seconds passed unnoticed several times during the tests.

## Opening the flyout

42. **The flyout leaves room for a taskbar that hides itself.** Windows counts that place as free, but the taskbar slides in just when somebody clicks the icon beside the clock. It covered the lowest 36 units of the flyout.
43. **Opening LinkDeck a second time brings it to the front.** Windows gives only the program that was just started the right to come forward, so the second start passes that right on. If the flyout is open behind another window, asking for it again shows it. Before, that closed it.

## Blocking that looks after itself

44. **The guard checks that lookups still come to it, and sends them back when they do not.** Another program had put the network back to automatic on the test PC. LinkDeck still said that blocking was on, but nothing was refused. The guard now hears of every change to an adapter's settings, from the registry, because Windows has no notice for a changed name server. If the name server was only reset, it asks the broker to point the adapter at the guard again, at most three times an hour. If somebody chose another server, it changes nothing: LinkDeck then reports "Website blocking is not working" with a Fix button.
45. **Repeating a permission needs no second question.** The broker still holds the old name servers of an adapter that the person had agreed to. Only for such an adapter may the guard ask, and only for this one action. A new adapter still brings up the question.
46. **The last word has Windows.** Correct settings do not prove that lookups arrive. So the agent asks Windows for `guard.linkdeck.invalid`, a name that only the guard can answer.
47. **"Turn on" works through its steps one after another.** All at once, the list of criminal networks was refused, because the guard was not running yet.

## Faster lookups

48. **The guard remembers up to 512 answers,** each for as long as its server allows, and for an hour at most. Many programs ask past the memory of Windows. A repeated lookup took 8 ms and now takes 0.14. Every new rule, setting or network empties the memory, and nothing is remembered behind a VPN or a sign-in page.
49. **The next name server is asked after 0.3 seconds, not 1.5,** while the first one may still answer. One that is late three times in a row changes places with the one that answered. With a silent first server every lookup took 1.5 seconds. Now the first three take 0.3, and the rest are as fast as usual.
50. **The old block list stays until the new one has arrived.** Choosing another size used to leave the PC without a list during the download. After a failed download, the guard tries again after 1, 5 and 25 minutes, then every hour, and as soon as the network changes.

## After a crash

51. **Every crash is written down** in `crash.log`, in LinkDeck's data folder: when, which program, and which line of code. The report for support names the place but leaves out the message, because that can hold names and addresses. The two services have no folder that a person could open, so they write to the Windows event log.
52. **The agent comes back by itself, at most three times in ten minutes.** The start after that is a careful one: LinkDeck shows everything, but does nothing by itself, such as reconnecting devices. That is the design's safe mode. The design leaves the restart to a logon task, which decision 22 replaced, so the agent starts its own successor.
53. **The window comes back once, on the first page,** and says why, because the page that was open may be the reason.
54. **A crash in LinkDeck's own code writes no memory dump.** Windows held the program for four to five seconds while writing it, and the next one had to wait. Now the new window is there after about 0.6 seconds. Faults outside LinkDeck's code still get a dump.

## Choosing what to block

55. **Every kind of blocking has its own switch, and all of them are off at first.** Ads, adult sites, scam sites, safe search, the YouTube limit, ways around, pages without encryption and criminal networks do not depend on each other. A choice that needs website blocking turns it on, because alone it would do nothing. The person's own exceptions beat every list.
56. **All lists come from HaGeZi, and the riskier ones are left out.** They are GPL-3.0 like LinkDeck, they come in one format, and they are updated daily. For ads there are Light, Normal and Strong (HaGeZi's Pro). By HaGeZi's own description, the two larger lists break more sites. None of 105 everyday sites was on the lists for Normal or Strong on 1 January 2027.
57. **Each list is a list of its own.** One big list would be faster to search, but then nobody could say which list refused a site, or drop one without loading the others again. With 769,673 names, a refused lookup takes 0.09 ms.
58. **"Blocked lately" holds 50 names, in memory only.** A site often fails because of another name that nobody sees, so LinkDeck shows what it refused, with an Allow button. A name on the adult list is never noted, not even when another list refused it first. What somebody tried to open there is nobody's business.
59. **Safe search works through the search engine's own second address.** Google, Bing, DuckDuckGo and YouTube each have a server that always leaves adult results out. The guard hands out its address under the usual name, and the certificate still fits. YouTube's own check page confirmed both limits. Search engines without such an address are refused.
60. **The rule about pages without encryption is a Windows filter for browsers only.** Windows checks certificates and fetches updates over HTTP, so a rule for every program would do harm. The broker accepts only a fixed list of browser names for it, and asks no extra question. The rule covers public addresses, so a router or a printer at home still opens. It rests on a network with a sign-in page, and it stays active with a VPN.

## After a review of the whole program

61. **A blocked program or address is blocked in both directions.** The filters covered only connections that this PC starts. A blocked program could still take one that came from outside. Each such rule now has a second pair of filters for incoming connections. The rule about pages without encryption needs none, because browsers only connect outwards. Rules for addresses from version 0.1.0 get the other direction at the next start. For a program, LinkDeck's helper service would ask you again, so that rule is completed when you block the program once more.
62. **A rule can have any number of filters, and all of them are on record.** Version 2 of the history file keeps them in one column. While LinkDeck replaces one of its own two rules, the old and the new filters are both on record. So whatever fails in between, nothing stays in Windows that nobody could remove.
63. **The earlier name servers come back before the guard stops,** not after it. In the old order a failure in between left Windows asking a server that no longer answered.
64. **Unblocking takes back your own rule and nothing else.** If a public list still refuses the name, LinkDeck says which one, and a second "Allow" adds the exception. The other way round, blocking a name takes it off the list of sites that are always allowed. A rule that ends by itself, or a block that is undone, never adds an exception either.
65. **The line to Windows' Wi-Fi service is opened again when it breaks.** Windows forgets every line when that service restarts. LinkDeck then showed no Wi-Fi adapter until its own next start.
66. **The window starts with normal priority.** Windows gives a new program the priority of the one that starts it, and the agent runs at the lowest while nobody looks. On a busy PC the window had to wait behind everything else.
67. **"Delete my history" keeps what you chose for a device,** such as "never connect". That is a setting, and the device would otherwise connect by itself again.
68. **The first day of counting brings no notices about new programs.** It used to be the first hour, or only two minutes when counting began just before the full hour. Then every usual program was reported as new.
69. **The agent waits in the guard, not in a loop.** With criminal networks blocked and traffic not counted, the guard answered at once with nothing, and the agent asked again at once, without end. Now the guard keeps the question until there is something to say.
70. **The rule about pages without encryption looks for the program behind a connection.** Antivirus and VPN programs that check web pages take over the browser's connections. The browser then only talks to this PC, so a filter for "this browser on port 80" never matched, and the switch said "on" while every page still opened. NordVPN's Threat Protection did this on the test PC. Windows also knows which program asked first, and the filter now uses that. Blocking a program or an address was not affected.
71. **Devices at home stay open, even if their addresses look like the internet.** Some providers give every device a public address, and most IPv6 networks do. The rule about pages without encryption took such a router for a website. It now leaves out the networks this PC is part of, and LinkDeck renews it when you join another one. A network tells its own size, so only small ones count: up to 4096 IPv4 addresses, or one IPv6 network. The addresses are cut out of the rule. A second rule that lets them through would also let a browser through that you blocked.

## Notices, more lists and updates

72. **Every filter has a permanent number of its own.** LinkDeck used to remember the number that Windows gives a filter. Microsoft does not say that this number stays the same after a restart, and with another one "Allow" would have left the filter in place without a word. Now the number is part of the filter's key, which Windows keeps. Filters from version 0.1.0 still go by the old number.
73. **A notice says which page was stopped, with a button to allow it.** The browser only says that the page sent no data. Windows reports each connection that a filter refuses, but only to administrators. So LinkDeck's guard gets the right to hear these reports, and nothing more. It knows the website from its own name lookups, so the notices need website blocking to be on. There is one for each website in an hour, and at most five in an hour together. What a browser contacts by itself, such as a check of certificates, brings no notice. Nothing polls: one thread waits until Windows reports something.
74. **A website that may open without encryption is an address in the filter.** Windows' filter does not know names. So other websites at the same address open too, and the window says so. LinkDeck looks the names up again on every network, and adds a new address when Windows stops a website that is allowed. There is room for 30 websites.
75. **Gambling sites and social media are two more lists from HaGeZi,** off at first. YouTube and messengers such as WhatsApp are not part of the second one. Names of gambling sites are never shown in the list of names refused lately, like those of adult sites. None of these lists brings a notice, because a page full of ads would bring dozens.
76. **LinkDeck looks for updates only when you ask, or once a day if you switch that on.** It asks GitHub for the list of releases. That is off at first, because LinkDeck contacts nobody by itself.
77. **An update installs itself only if the project signed it.** The list of checksums of a release carries a signature, and the public half of the key is part of LinkDeck. The key is on the maintainer's PC and not on GitHub, so somebody who gets into the GitHub account still cannot send programs to anybody's PC. Without a signature, or in a portable copy, LinkDeck opens the page of the new version instead.
78. **The update runs behind Windows' own question for an administrator, not in the helper service.** An eleventh action of that service could be reached by every program on the PC. Instead the installed `ld-broker.exe` starts a second time with administrator rights. It reads the download into memory, checks it again, and refuses every version but the one you chose. Programs that run are renamed, so nothing has to be closed. A note on the disk says where the old files are, until the new version runs. If website blocking does not answer with it, or the power fails in between, the old version comes back.
79. **The guard tells two signed-in people apart.** Each of them has an agent, and both wait for news. A newer one used to send the older one away with an empty answer, which then asked again at once and sent the newer one away, without end. Now the older one hears that it was replaced, and rests. The pipe says whose agent it is, because the guard may not ask Windows about the programs of a person.
80. **The search for a new version reads GitHub's public feed of releases.** GitHub's interface for programs answers only 60 questions an hour for each internet address. A VPN, and many providers, share one address among many people, and on the test PC the search failed several times a day. The feed has no such limit in its answers. It does not say which files a release has, so LinkDeck asks for the signed list of each newer version, and offers "Install" only if the signature is right. The feed can name a version that is still a draft. Nobody can download its files yet, so LinkDeck goes on to the version before it.

## Not built yet

- A password for the blocking switches. It would need a second Windows account to mean anything.
- Automation rules, showing a saved Wi-Fi password after Windows Hello, sound routing per app, and the active Bluetooth codec. The design plans them for later or as experiments.

- The MSIX package, the signed release and the Store version. They need a certificate and accounts.
- `cargo-fuzz` needs a toolchain that was not available. Instead, a test sends 300,000 random and damaged messages through the decoder.
