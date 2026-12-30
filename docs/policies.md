# Policies

## Code signing

The releases are not signed yet. The plan is free code signing by [SignPath.io](https://signpath.io), with a certificate from the [SignPath Foundation](https://signpath.org). Windows then shows SignPath Foundation as the publisher, not LinkDeck.

- Release files come only from the project's CI, from a version tag. Nobody uploads a build by hand.
- A maintainer approves each release by hand. As soon as there is a second maintainer, two have to agree.
- Everyone with write access uses two-factor sign-in.
- Only programs built from this repository are signed. The Windows App Runtime is Microsoft's and is never part of a package.

| Role | Who |
|---|---|
| Committers and reviewers | [monikeo](https://github.com/monikeo) |
| Approvers | [monikeo](https://github.com/monikeo) |

## Privacy

LinkDeck has no account, no telemetry and no server. By itself it contacts only:

- the publishers of the block lists you switch on, once a day,
- your router, to measure the delay,
- the name servers you chose, while website blocking is on.

The network tools contact only what you type. History and settings stay on your PC, in `%LOCALAPPDATA%\LinkDeck`, and "Delete my history" clears them. Website names stay in memory and are never written to disk. Location access is needed because Windows asks for it before it lists Wi-Fi networks. LinkDeck never reads your position.

## Name

The license lets everyone change LinkDeck and pass it on. The name and the icon are not part of that. A changed version needs its own name and icon, and may say "based on LinkDeck". Unchanged builds, and packages that only adapt it to a distribution channel, may keep the name.
