# QuicLib4Pascal — lightweight brand guide

## Primary mark

- **Default:** [`logo.svg`](logo.svg) — **loop**: one round-capped stroke makes a single loop and runs on along the baseline, forming a **Q**, with an **amber dot** just ahead of it. Reads as **one round trip, with data already on its way** (QUIC's handshake and 0-RTT) — a transport, not a single algorithm.
- **Dark UI:** [`logo-dark.svg`](logo-dark.svg) — same layout with a **near-black indigo** badge, a slightly cooler stroke and a lighter amber dot.

## Palette (default logo)

| Role | Hex | Notes |
|------|-----|--------|
| Badge top | `#3b2f8f` | Gradient start. |
| Badge bottom | `#1c1650` | Gradient end. |
| Badge gradient axis | `(0,0)–(1,1)` | Diagonal. |
| Stroke (loop and tail) | `#f1efff` | The connection; width 11 on the 128 grid, round caps. |
| Accent dot | `#fbbf24` | The 0-RTT data; the only warm element, use it once. |

Dark variant uses badge `#131129`–`#08071a`, stroke `#e4e1ff`, accent dot `#fcd34d`.

**Banner background** (flat fill behind the logo for wide social and Open Graph PNGs [here](export/)): RGB **60, 47, 143** (`#3c2f8f`) — the same deep indigo as `#3b2f8f` to the eye; +1 red avoids matching the badge-top pixel-for-pixel so the squircle edge survives. The **SVG** keeps gradient top `#3b2f8f`.

## Typography (pairing)

The logo has **no embedded wordmark**. When setting type next to the mark:

- Prefer **clean sans-serif** system or UI fonts (e.g. Segoe UI, Inter, Source Sans 3).
- **Do not** use Embarcadero's proprietary Delphi logotype fonts or official Delphi product logos alongside this mark in a way that suggests a product bundle.

## Clear space

Keep padding around the badge at least **1/4 of the mark's width** (e.g. ~32 px clear space on a 128 px square canvas). Do not crowd badges, buttons, or text against the curved corners.

## Minimum size

- **Favicon / IDE:** readable at **16×16** when exported to ICO (the ring is about 8 px across and the amber dot stays a separate pixel group); prefer **32×32** or larger for clarity.
- **README / docs:** **128–200 px** wide for the SVG or equivalent raster is typical.

## Correct use

- Scale **uniformly** (preserve aspect ratio).
- Place on **solid or subtly patterned** backgrounds with enough contrast (use [`logo-dark.svg`](logo-dark.svg) on dark pages).
- Prefer **SVG** for web; use **PNG** only where required (some social crawlers, legacy tools).

## Incorrect use

- Do not **stretch** or **skew** the badge.
- Do not **close** the ring, **move** or **recolour** the dot, or add a diagonal tail (it would read as a magnifier).
- Do not **change hue** arbitrarily (keep the palette cohesive with the table above, or update this doc when rebranding).
- Do not **outline** with clashing neon colors for "effect."
- Do not **crop** the rounded square into a harsh rectangle that removes the corner radius entirely.
- Do not **add** third-party logos *inside* the badge.

## Wordmark

"QuicLib4Pascal" in plain text beside or below the mark is sufficient; no official custom logotype is required.
