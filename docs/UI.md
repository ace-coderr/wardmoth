# Dashboard design

The look was chosen after studying a public dark "crypto product" template for its visual
tokens only: how dark the background is, how cards are edged, how headings are labelled.
None of its text, images, icons, logo or page layout is used. The mark, the moth art, the
icons and every line of copy here are Wardmoth's own.

## Colour

| Token | Value | Use | Contrast on the page |
| --- | --- | --- | --- |
| `--bg` | `#050503` | page | |
| `--card` | `#151512` | cards, tables | |
| `--card-2` | `#1d1c18` | raised rows, inputs | |
| `--line` | `rgba(214,168,72,.20)` | hairline card borders | decorative |
| `--line-strong` | `rgba(214,168,72,.55)` | buttons, inputs, focus | |
| `--gold` | `#d4a548` | the brand: buttons, numerals, links | 9.0 : 1 |
| `--gold-hot` | `#f2cd76` | hover, active | 13.4 : 1 |
| `--text` | `#f4efe3` | body text | 17.8 : 1 |
| `--dim` | `#c3bcab` | secondary text | 10.8 : 1 |
| `--muted` | `#97907f` | labels | 6.4 : 1 |
| `--bad` | `#ff6b5e` | **malicious**, errors | 7.3 : 1 |
| `--good` | `#6fd39b` | **safe**, verified | 11.1 : 1 |

Red only means malicious (or a failure), green only means safe (or verified), gold is the
brand and never a verdict. Text on a gold fill is `#14100a` (8.4 : 1). Colour is never the
only signal: every verdict also says it in words.

## Type

| Role | Face | Sizes |
| --- | --- | --- |
| Display | Chakra Petch 600/700, a squared techno face (OFL) | h1 `clamp(2.2rem, 4.6vw, 3.6rem)`, h2 `clamp(1.6rem, 3vw, 2.3rem)`, h3 `1.15rem` |
| Stat numerals | Chakra Petch 700, gold | `clamp(2.2rem, 5vw, 3.4rem)` |
| Body | Instrument Sans 400–600 (OFL) | `1rem / 1.65`, small `.875rem`, label `.75rem` |
| Code, hashes | the system monospace | `.86em` |

Fonts are served from `web/assets/fonts/`. No page makes a request to any third party.

## Space, shape, light

- Spacing steps: 4, 8, 12, 16, 24, 32, 48, 72, 104 px. Sections are 104 px apart (64 on phones).
- Radius: 8 px controls, 14 px inner boxes, 20 px cards, full for pills.
- Cards: `--card` with a 1 px `--line` border. Hover lifts 2 px and brightens the border.
- Glow: reserved for the things that matter. `--glow` = `0 0 0 1px rgba(214,168,72,.35), 0 0 48px -8px rgba(214,168,72,.45)` on the live panel; a soft 6 px gold shadow on the primary button.
- Section label: a gold-outlined pill centred over a centred heading.
- Footer: a wide arc of gold light along its top edge.
- FAQ: the open item turns solid gold with dark text.

## Motion

- Entrance: blocks rise 18 px and fade in once, 600 ms, staggered by 60 ms.
- Live rows: a new row slides in and flashes a gold edge for 1.6 s.
- Counters: numbers count up over 900 ms the first time and on change.
- Signature: the moth beats its wings (1.1 s), drifts toward the flame (9 s loop), the flame's
  glow breathes (3.6 s) and embers rise.
- Phone mock-up: concentric rings pulse slowly behind it.
- `prefers-reduced-motion: reduce` switches all of it off and shows the final state.

Only `transform` and `opacity` are animated.

## The mark

A rounded tile, gold on black: a moth seen from above, wings open, under a single flame-shaped
spark between its antennae. `web/favicon.svg` is the source; the PNG and ICO icons are
rendered from it by `python web/make_icons.py render` and then `resize`.
