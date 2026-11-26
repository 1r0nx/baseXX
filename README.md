# Multi-Base Decoder

A command-line Python tool that takes an encoded string as input and automatically attempts to decode it against **24 encoding variants** spanning Base32 through Base65536. Only successful, human-readable results are displayed — making it especially useful for CTF challenges, reverse engineering, and quick forensic analysis.

---

## Supported Encodings

| Encoding | Variant | Details |
|----------|---------|---------|
| Base32 | Standard | RFC 4648 — alphabet A-Z, 2-7 |
| Base32 | Hex | RFC 4648 §7 — alphabet 0-9, A-V |
| Base32 | Crockford | Human-friendly — no I, L, O, U |
| Base45 | — | RFC 9285 — used in COVID QR codes |
| Base58 | Bitcoin | No 0, O, I, l to avoid visual ambiguity |
| Base58 | Flickr | Same characters, different ordering |
| Base58 | Ripple | Custom alphabet for Ripple addresses |
| Base62 | — | 0-9, A-Z, a-z — used in short URLs |
| Base64 | Standard | RFC 4648 — with automatic padding |
| Base64 | URL-safe | Uses `-` and `_` instead of `+` and `/` |
| Base64 | MIME | Ignores line breaks |
| Base85 | Ascii85 | Adobe / PostScript format |
| Base85 | RFC 1924 | Python btoa / ZeroMQ variant |
| Base85 | Plain | Ascii85 without `<~` `~>` delimiters |
| Base91 | — | Compact encoding using 91 printable characters |
| Base92 | — | Pair-based encoding, divisor 91, 13 bits per pair |
| Base122 | — | 7 bits per byte; NUL, LF, CR, `"`, `&`, `\` are escaped (binary-safe, used in CTF text files) |
| Base36 | — | `0-9` and `A-Z` (case-insensitive), one big-endian integer |
| Base100 | — | One emoji per byte: code point U+1F3F7 + byte |
| Base65536 | — | 16 bits per Unicode character (qntm reference), optional final 8-bit character |
| Z85 | — | ZeroMQ Base85 variant: 5 characters per 4 bytes |
| z-base-32 | — | Zimmermann's human-oriented base32, lowercase, no padding |
| uuencode | — | Unix-to-Unix encoding (mail, Usenet); `begin`/`end` lines optional |
| xxencode | — | Same layout as uuencode, alphabet `+-0-9A-Za-z` |

Geohash was deliberately left out: it decodes to coordinates, not to bytes, so it does not fit the text output.

---

## Requirements

No external dependencies. The script uses only Python standard library modules (`base64`, `string`, `sys`).

**Python 3.6+** is required.

---

## Installation

You can copy the script in /usr/bin and use it as a simple command

---

## Usage

```bash
baseXX.py <encoded_string>     # decode the given string
baseXX.py -f <file>            # decode the contents of a file
baseXX.py -                    # decode data piped on stdin (explicit)
baseXX.py                      # interactive prompt (or read from a pipe)
cat file | baseXX.py           # decode data piped on stdin
baseXX.py -h | --help          # show help
baseXX.py <...> --full         # print the whole decoded text (default: first 200 chars)
```

Leading/trailing whitespace (e.g. a trailing newline from a pipe or file) is
stripped automatically.

### Command-line mode

Pass the encoded string directly as an argument:

```bash
baseXX.py "SGVsbG8gV29ybGQh"
```

Output:
```
════════════════════════════════════════════════════════════
  Input string : SGVsbG8gV29ybGQh
════════════════════════════════════════════════════════════

  ✓ Base64 Standard
    → Hello World!

  → 1 result(s) found
```

### File mode

Decode the contents of a file with `-f` / `--file`. The file is read as raw
bytes, so binary encodings such as Base122 work directly:

```bash
baseXX.py -f mybirthday.txt
```

### Pipe / stdin mode

Data piped on stdin is decoded directly — handy for chaining in CTF workflows.
`-` makes the stdin read explicit:

```bash
echo "SGVsbG8gV29ybGQh" | baseXX.py
cat mybirthday.txt | baseXX.py -
```

Stdin and files are read as raw bytes, and only surrounding ASCII whitespace
is stripped. A leading or trailing space that is part of Base122 data would
therefore be lost.

### Interactive mode

Run the script without arguments to enter an interactive prompt:

```bash
baseXX.py
```

```
  ╔══════════════════════════════╗
  ║     Multi-Base Decoder       ║
  ║  Base32/45/58/62/64/85/91/92 ║
  ╚══════════════════════════════╝

  Type 'quit' to exit.

  Enter encoded string: 
```

Type `quit`, `exit`, or `q` to leave the interactive prompt.

---

## How It Works

1. The input string is passed to each of the 16 decoder functions in sequence.
2. Each decoder attempts to interpret the string according to its encoding rules.
3. A result is only displayed if it passes a **printability filter** — at least 70% of the decoded characters must be printable ASCII. This suppresses garbage output from false positives.
4. **Duplicate results** are automatically deduplicated (e.g. Base64 Standard and MIME often produce the same output).
5. If no decoder succeeds, tips are shown to help diagnose the issue.

---

## Notes on Base92

The Base92 implementation uses the following specific rules, determined empirically from known encoded/decoded pairs:

- **Alphabet**: `chr(34)` to `chr(126)` excluding the backtick `` ` `` (chr 96) — 92 characters total
- **Encoding**: characters are processed in pairs; each pair encodes 13 bits using `val = c1 × 91 + c2`
- **Trailing character**: if the string has an odd length, the last character encodes 6 bits

> Standard Base92 implementations vary significantly. This implementation matches the variant commonly found in CTF challenges.

---

## Output Format

- **Green** `✓ Encoding Name` — a decoder successfully produced a readable result
- **Yellow** `→ decoded text` — the decoded output (truncated at 200 characters)
- **Red** `✗ No valid decoding found` — no decoder returned a printable result

---

## Tests

The test suite in `test/` round-trips every decoder: it encodes a known
plaintext with an independent reference encoder, then checks the matching
decoder recovers it.

```bash
pip install pytest
pytest
```

Tests also run automatically on every push and pull request via GitHub Actions
(`.github/workflows/tests.yml`).
