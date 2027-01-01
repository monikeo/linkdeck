# Security

## Report a hole

Please report it privately: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public ticket.

You get an answer within 7 days. Tell us what you did, what happened, and which version you used (`ld version`). If you want, we name you when the fix is out.

Only the newest release gets fixes.

## What is worth a report

- A way for another program or another user to make the broker service act
- A way to read Wi-Fi passwords or pairing codes from memory, logs, the database or a report
- A device name, a network name, a DNS answer or a block list that crashes a LinkDeck program or makes it do more than show text
- A block rule or a name server that stays behind after LinkDeck is removed

## What LinkDeck cannot protect from

- **Malware that already runs as you.** Signature checks and the broker's own question make its work harder, and no more than that.
- **Encrypted lookups.** A VPN, or a program that brings its own encrypted name lookups, goes around website blocking. "Ways around blocking" makes that harder and no more.
- **The first connection of a new program.** Without a kernel driver LinkDeck can only report it just after it happened.
- **Connections that are open already.** A new rule for a program or an address stops new ones, in both directions. An open one stays until it closes.

## How it is built

- The window and the agent run with your own rights. Only the broker has system rights. It accepts ten fixed actions, checks who is calling and every value, and asks you itself before a risky one.
- The guard runs under Windows' limited LocalService account.
- The pipes accept only your own sign-in session, or LinkDeck's own programs.
- An update installs itself only if the list of its checksums is signed with a key that is not on GitHub. It runs behind Windows' own question for an administrator, and it refuses an older version.
- There is no telemetry and no account.
