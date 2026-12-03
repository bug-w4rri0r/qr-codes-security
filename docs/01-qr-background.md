# 1. QR code background

QR codes are two-dimensional barcodes standardized in ISO/IEC 18004. They were created by Denso Wave
in 1994 for tracking automotive parts; the standard contains no mechanism for issuer authentication.

## Symbol anatomy

![Anatomy of a QR code symbol](img/qr-anatomy.png)

*Authors' own schematic, adapted from Adafruit Industries, "Anatomy of a QR Code" (2011).*

| Region | Function |
|---|---|
| Finder patterns | three large squares in the corners; position and orientation |
| Timing patterns | alternating modules between the finder patterns; module size |
| Alignment patterns | correction of perspective distortion (version 2 and larger) |
| Format information | error correction level and mask index, next to the finder patterns |
| Version information | only in version 7 and larger |
| Quiet zone | white margin of at least 4 modules |
| Data region | payload interleaved with error correction codewords |

## Encoding modes

| Mode | Characters | Use |
|---|---|---|
| Numeric | 0–9 | highest density (10 bits per 3 digits) |
| Alphanumeric | 45 characters (digits, upper case, some symbols) | upper-case URLs |
| Byte | 8-bit data | text and binary data such as signatures, keys, certificates |
| Kanji | Shift-JIS | Japanese text |

## Versions and error correction

Version *v* has 17 + 4*v* modules per side: 21 × 21 for version 1, 177 × 177 for version 40.

| Level | Recovers about | Typical use |
|---|---|---|
| L | 7 % | maximum capacity |
| M | 15 % | balanced |
| Q | 25 % | high reliability |
| H | 30 % | robust physical labels |

A higher level adds redundancy. The same text then needs a larger version, so the modules become
smaller at the same printed size (see part 4 for the measured effect).

## Bitstream (byte mode)

| Field | Size (bits) | Description |
|---|---|---|
| Mode indicator | 4 | `0100` selects byte mode |
| Character count | 8 or 16 | 8 bits up to version 9, 16 bits from version 10 |
| Data | 8 × N | payload bytes |
| Terminator | up to 4 | `0000` |
| Bit padding | 0–7 | alignment to a byte boundary |
| Byte padding | variable | alternating `0xEC`, `0x11` |

Reed–Solomon error correction codewords follow. Before rendering, each of eight mask patterns is
applied to the data region by XOR and rated with a penalty score; the encoder keeps the best one and
stores its index in the format information.

## Capacity in byte mode (bytes)

| Version | M | Q | H |
|---|---|---|---|
| 10 | 213 | 151 | 119 |
| 20 | 666 | 482 | 382 |
| 26 | 1322 | 980 | 842 |

## Base64 or binary

Base64 represents 3 bytes with 4 characters (about 33 % overhead); a 64-byte signature becomes 88
characters. The tools store Base64 text for compatibility with libraries and camera applications.
The effect of raw byte mode on the QR version is measured in
[`experiments/results/e1_paper_codes.csv`](../experiments/results/e1_paper_codes.csv); the reader does
not implement it.
