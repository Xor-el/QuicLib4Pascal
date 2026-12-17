# QuicLib4Pascal branding

This folder holds the **project logo** and derivative assets for README, social previews, and optional IDE package icons.

## Meaning

The mark is a **rounded badge** with a single **stroke** that makes **one loop** and then runs on along the baseline, forming a **Q** without drawing a letter. An **amber dot** sits just ahead of the stroke's end. In QUIC terms:

- **One loop is one round trip** — the handshake (1-RTT), after which the line simply continues as the connection.
- **The amber dot is 0-RTT** — data that leaves ahead of the finished loop, before the round trip completes.
- **Motion, not a static letter** — the ring is deliberately left open, so the start of the stroke sits just above the tail.
- **Clarity** — readable at small sizes (favicon / package icon).

It is **not** derived from Embarcadero, Delphi, the IETF, or any other artwork. Do not combine it with third-party trademarks in a way that implies endorsement.

## Files

| File | Use |
|------|-----|
| [`logo.svg`](logo.svg) | **Source of truth** (light UI / default README on GitHub light theme). |
| [`logo-dark.svg`](logo-dark.svg) | Dark backgrounds (docs sites, dark-themed pages). |
| [`BRAND.md`](BRAND.md) | Colors, clear space, minimum size, do / don't. |
| [`export/`](export/) (`*.png`) | Raster exports (GitHub social 2:1, Open Graph, social header, square avatar). |
| [`icons/`](icons/) (`*.ico`) | Multi-resolution Windows icon for `.dproj` / `.lpi`. |

## License

The **library source code** is under the project [MIT License](../../LICENSE). The **logo files in this directory** are also released under the **MIT License** unless the repository maintainers specify otherwise in a future commit; you may use them to refer to QuicLib4Pascal. Do not use them to misrepresent authorship or to imply certification by the authors.

## Regenerating PNG and ICO

The `.svg` files are the source of truth; the raster and icon files are generated from [`logo.svg`](logo.svg). After changing the SVG, regenerate with one of:

- **Inkscape** (CLI): `inkscape logo.svg --export-type=png --export-width=512 -o export/logo-512.png` (repeat for the sizes [listed here](export/README.md)).
- **ImageMagick** 7+: `magick logo.svg -resize 512x512 export/logo-512.png`, and for the icon `magick logo.svg -define icon:auto-resize=16,32,48,256 icons/QuicLib4Pascal.ico`.
