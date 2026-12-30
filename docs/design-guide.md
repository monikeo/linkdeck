# LinkDeck design guide

How the window looks and behaves. The values live in one place in the code, [parts.rs](../crates/ld-ui/src/parts.rs), so a screen never invents its own.

## Three rules

1. **Problems first.** A fault stands at the top of the flyout and of its screen: the cause in one plain sentence, then one button.
2. **One main action per screen.** Only that button uses the accent color.
3. **Nothing jumps.** Rows keep their place while devices come and go. Results appear in a bar at the bottom edge, so the list above never moves under the pointer.

## Color

Every color comes from the Windows theme, so light, dark and high contrast work without a second design.

| Use | Theme brush | Where |
|---|---|---|
| Window | Mica | Behind everything |
| Card | `CardBackground`, `CardStroke` | Groups of rows |
| Text | `PrimaryText` | Everything to read |
| Quiet text | `PrimaryText` at 75%, or 100% in high contrast | Second lines, hints |
| Accent | The user's own Windows accent | The main button, the chosen page, switches |
| Fault | `SystemCritical` | The icon of a fault, and nothing else on a screen |
| Result | The colors of Windows' own message bar | Only the result bar: green after a success, red after a failure, and the accent when LinkDeck needs something from you, such as a pairing code |

State is never shown by color alone. Each state has a word, and most have an icon too. No screen uses green for "fine", because the toolkit has no theme color for it and a fixed green would fail in high contrast.

## Type

Segoe UI Variable, the Windows 11 default, in four sizes. Windows scales them with the user's text size.

| Name | Size and weight | Use |
|---|---|---|
| Title | 28, semibold | The name of the screen |
| Heading | 20, semibold | A number or name that a screen is about |
| Body | 14, regular or semibold | Rows, buttons, section names |
| Caption | 12, regular | Second lines, hints, times |

## Spacing

Everything sits on a grid of 4.

| Value | Use |
|---|---|
| 4 | Between a name and its second line |
| 8 | Between buttons, chips and cards that belong together |
| 12 | Inside a row, above and below |
| 16 | Inside a card, and the page edge in a narrow window |
| 24 | Between sections, and the page edge in a medium window |
| 32 | The page edge in a wide window |

Corners are 8 for cards and 4 for controls. A row is at least 48 high, so it is easy to hit by touch. Content stays at most 960 wide and lines up with the title.

## Components

| Component | What it is |
|---|---|
| Fault card | Icon, title, cause, one button. More steps open below it. |
| Card | A titled group of rows with one border and thin lines between them |
| Row | Icon, name, second line, then one button at the right. Where there is no room for it, the button moves below the text. |
| Row menu | "More" button for the rare actions, so the row keeps one main action. It stays at the right end, and so does the arrow of a row. |
| Tabs | The parts of a screen. Where their names do not fit side by side, a list takes their place, so no name is cut off. |
| Details | An arrow at the end of a row opens everything Windows knows about the device, in groups with a heading, and a button that copies it all. It is read only when somebody opens it. |
| Windows link | "More in Windows Settings" at the end of a screen goes to the matching page there |
| Chip | A switch for a radio: icon, name and state. Pressed means on. |
| Result bar | What happened and what to do next, at the bottom. Good news leaves by itself, bad news stays until it is closed. |
| Empty state | One sentence that says why there is nothing, and a button when something can be done |

## States

| State | What the screen shows |
|---|---|
| Loading | A small ring with a sentence, after 300 ms. A quick answer never flashes a ring. |
| Empty | Why it is empty, and what to do |
| Error | What happened and what to do next, with "Try again" |
| Offline | "LinkDeck's background program is not running", and it reconnects by itself. The last known list stays, with its buttons off. |
| Permission needed | Why Windows asks, and a button that opens the prompt |
| Working | The button's row shows a ring and the button is off. Everything else stays usable. |

## Layout

The width counts after the user's text size is taken out, so 200% text gets the narrow layout early instead of cut words. The smallest window is 376 by 488 at every display scaling.

| Window | Width | Navigation | Content |
|---|---|---|---|
| Narrow | under 640 | Behind the menu button | One column, lists of answers below their text |
| Medium | 640 to 1007 | Icons only | One column |
| Wide | 1008 and more | Icons and names | Two columns where a screen has two parts |

Every screen starts at the same place, whatever it holds. In a window with room to spare, the page sits in the middle.

The flyout is 360 wide and always uses the narrow layout. From 130% text its three switches stand below each other, one line each. Text wraps. It is never cut off without a way to read it.

## Motion

Only the short transitions that Windows controls bring. LinkDeck adds none of its own, so "Animation effects: off" in Windows is respected without extra code.

## Keyboard and screen readers

- The flyout opens with the cursor in the search box. Enter runs the first result. Esc clears the search, and then closes the flyout.
- Tab reaches every control in reading order. The flyout is the one exception: its search box comes before the radio switches, so a key pressed while it opens lands in the box and never switches a radio off.
- Every control has a name that makes sense alone: "Disconnect Pixel Buds", not "Disconnect". `tools\audit-window.ps1` checks that no name is missing or used twice, that no control or tab is cut off at the side, and that every title starts at the same place.
- Page titles and section names are headings, so a screen reader can jump between them.
- Results are announced politely. A newer one replaces one that was not read yet.

## Words

- Say what happened and what to do next: "Photos is using Backup SSD. Close it and try again."
- Buttons say what they do: "Eject", "Forget network". Never "OK" alone.
- Sentence case, no exclamation marks, no codes without words.
