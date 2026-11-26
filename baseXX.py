#!/usr/bin/env python3
"""
Multi-Base Decoder
Attempts to decode an encoded string using Base32, Base45, Base58,
Base62, Base64, Base85, Base91, Base92, Base122 and their variants.
"""

import base64
import os
import string
import sys


# ─────────────────────────────────────────────
# UTILITIES
# ─────────────────────────────────────────────

def try_decode_bytes(raw: bytes) -> str:
    """Decode raw bytes into a string: UTF-8 when valid, otherwise latin-1
    (which maps every byte, so this never fails)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def is_printable(s: str) -> bool:
    """Return True if at least 70% of the string's characters are printable."""
    if not s:
        return False
    printable = sum(1 for c in s if c in string.printable)
    return printable / len(s) >= 0.7


# ─────────────────────────────────────────────
# BASE 32
# ─────────────────────────────────────────────

def decode_base32_standard(s: str):
    """Base32 standard RFC 4648 (A-Z, 2-7)."""
    try:
        # Add padding if necessary
        pad = (8 - len(s) % 8) % 8
        result = base64.b32decode(s.upper() + "=" * pad)
        return try_decode_bytes(result)
    except Exception:
        return None


def decode_base32_hex(s: str):
    """Base32 Hex (0-9, A-V) — RFC 4648 §7."""
    STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    HEX      = "0123456789ABCDEFGHIJKLMNOPQRSTUV"
    try:
        upper = s.upper()
        translated = upper.translate(str.maketrans(HEX, STANDARD))
        pad = (8 - len(translated) % 8) % 8
        result = base64.b32decode(translated + "=" * pad)
        return try_decode_bytes(result)
    except Exception:
        return None


def decode_base32_crockford(s: str):
    """Base32 Crockford — human-friendly alphabet (no I, L, O, U)."""
    CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    STANDARD  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    try:
        upper = s.upper().replace("I", "1").replace("L", "1").replace("O", "0")
        translated = ""
        for c in upper:
            idx = CROCKFORD.find(c)
            if idx == -1:
                return None
            translated += STANDARD[idx]
        pad = (8 - len(translated) % 8) % 8
        result = base64.b32decode(translated + "=" * pad)
        return try_decode_bytes(result)
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 45
# ─────────────────────────────────────────────

BASE45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

def decode_base45(s: str):
    """Base45 — RFC 9285 (used in COVID QR codes)."""
    try:
        n = len(s)
        if n % 3 == 1:
            return None  # Invalid length

        res = []
        for i in range(0, n, 3):
            chunk = s[i:i+3]
            if len(chunk) == 2:
                c, d = [BASE45_ALPHABET.index(x) for x in chunk]
                val = c + d * 45
                if val > 0xFF:
                    return None
                res.append(val)
            else:
                c, d, e = [BASE45_ALPHABET.index(x) for x in chunk]
                val = c + d * 45 + e * 45 * 45
                if val > 0xFFFF:
                    return None
                res.append(val >> 8)
                res.append(val & 0xFF)

        return try_decode_bytes(bytes(res))
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 58
# ─────────────────────────────────────────────

BASE58_BITCOIN  = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_FLICKR   = "123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"
BASE58_RIPPLE   = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

def _base58_decode(s: str, alphabet: str):
    """Generic Base58 decoder."""
    try:
        n = 0
        for char in s:
            idx = alphabet.find(char)
            if idx == -1:
                return None
            n = n * 58 + idx
        # Rebuild bytes
        result = []
        while n > 0:
            result.append(n & 0xFF)
            n >>= 8
        # Leading zeros (encoded as '1' in Bitcoin alphabet)
        pad = len(s) - len(s.lstrip(alphabet[0]))
        result.extend([0] * pad)
        result.reverse()
        return try_decode_bytes(bytes(result))
    except Exception:
        return None

def decode_base58_bitcoin(s):  return _base58_decode(s, BASE58_BITCOIN)
def decode_base58_flickr(s):   return _base58_decode(s, BASE58_FLICKR)
def decode_base58_ripple(s):   return _base58_decode(s, BASE58_RIPPLE)


# ─────────────────────────────────────────────
# BASE 62
# ─────────────────────────────────────────────

BASE62_ALPHABET = string.digits + string.ascii_uppercase + string.ascii_lowercase

def decode_base62(s: str):
    """Base62 standard (0-9, A-Z, a-z)."""
    try:
        n = 0
        for char in s:
            idx = BASE62_ALPHABET.find(char)
            if idx == -1:
                return None
            n = n * 62 + idx
        result = []
        while n > 0:
            result.append(n & 0xFF)
            n >>= 8
        result.reverse()
        if not result:
            return None
        return try_decode_bytes(bytes(result))
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 64
# ─────────────────────────────────────────────

def decode_base64_standard(s: str):
    """Base64 standard (RFC 4648) with automatic padding."""
    try:
        pad = (4 - len(s) % 4) % 4
        result = base64.b64decode(s + "=" * pad)
        return try_decode_bytes(result)
    except Exception:
        return None


def decode_base64_urlsafe(s: str):
    """Base64 URL-safe (- and _ instead of + and /)."""
    try:
        pad = (4 - len(s) % 4) % 4
        result = base64.urlsafe_b64decode(s + "=" * pad)
        return try_decode_bytes(result)
    except Exception:
        return None


def decode_base64_mime(s: str):
    """Base64 MIME — ignores line breaks."""
    try:
        cleaned = s.replace("\n", "").replace("\r", "").replace(" ", "")
        return decode_base64_standard(cleaned)
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 85
# ─────────────────────────────────────────────

def decode_base85_ascii85(s: str):
    """Base85 Ascii85 (Adobe / PostScript)."""
    try:
        # Add delimiters if missing
        data = s.strip()
        if not data.startswith("<~"):
            data = "<~" + data
        if not data.endswith("~>"):
            data = data + "~>"
        result = base64.a85decode(data, adobe=True)
        return try_decode_bytes(result)
    except Exception:
        return None


def decode_base85_rfc1924(s: str):
    """Base85 RFC 1924 (Python btoa / ZeroMQ)."""
    try:
        result = base64.b85decode(s)
        return try_decode_bytes(result)
    except Exception:
        return None


def decode_base85_plain(s: str):
    """Base85 without Adobe delimiters."""
    try:
        result = base64.a85decode(s, adobe=False)
        return try_decode_bytes(result)
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 91
# ─────────────────────────────────────────────

BASE91_ALPHABET = (
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
    '0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"'
)

def decode_base91(s: str):
    """Base91 — compact binary-to-text encoding."""
    try:
        decode_table = {c: i for i, c in enumerate(BASE91_ALPHABET)}
        v = -1
        b = 0
        n = 0
        result = bytearray()

        for c in s:
            if c not in decode_table:
                return None
            p = decode_table[c]
            if v < 0:
                v = p
            else:
                v += p * 91
                b |= v << n
                n += 13 if (v & 8191) > 88 else 14
                v = -1
                while n > 7:
                    result.append(b & 255)
                    b >>= 8
                    n -= 8

        if v > -1:
            result.append((b | v << n) & 255)

        return try_decode_bytes(bytes(result))
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 92
# ─────────────────────────────────────────────

# Alphabet: chr(34)..chr(126) excluding backtick ` (chr 96) = 92 characters
# Encoding: pairs of chars, val = c1*91 + c2, 13 bits per pair
# Trailing single char (odd length) encodes 6 bits
BASE92_CHARS = [chr(i) for i in range(34, 127) if i != 96]

def decode_base92(s: str):
    """Base92 — pair-based encoding (divisor 91, 13 bits/pair, 6 bits for trailing single char)."""
    try:
        if not s:
            return None
        # Verify all characters belong to the alphabet
        try:
            vals = [BASE92_CHARS.index(c) for c in s]
        except ValueError:
            return None

        bits_str = ""
        i = 0
        while i < len(s) - 1:
            val = vals[i] * 91 + vals[i + 1]
            bits_str += f"{val:013b}"
            i += 2
        if len(s) % 2 == 1:          # trailing single character
            bits_str += f"{vals[-1]:06b}"

        result = bytearray(
            int(bits_str[j:j + 8], 2)
            for j in range(0, len(bits_str) - 7, 8)
        )
        return try_decode_bytes(bytes(result)) if result else None
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 122
# ─────────────────────────────────────────────

# Byte values that cannot appear raw in a Base122 stream (NUL, LF, CR, ", &, \).
BASE122_ILLEGAL = [0, 10, 13, 34, 38, 92]

def decode_base122(s: str):
    """Base122 — 7 bits per byte. Illegal bytes are written as a 2-byte codeword
    holding the escape index plus the next 7 bits. Input is raw bytes, one
    character per byte (latin-1), so binary data survives intact."""
    try:
        raw = s.encode("latin-1")
        bits = []
        i = 0
        while i < len(raw):
            if raw[i] > 127:
                b1, b2 = raw[i], raw[i + 1]
                i += 2
                idx = (b1 >> 2) & 7
                if idx != 7:  # 7 means "no escaped byte in this codeword"
                    bits.append(f"{BASE122_ILLEGAL[idx]:07b}")
                bits.append(f"{((b1 & 1) << 6) | (b2 & 63):07b}")
            else:
                bits.append(f"{raw[i]:07b}")
                i += 1
        stream = "".join(bits)
        result = bytes(int(stream[k:k + 8], 2) for k in range(0, len(stream) - 7, 8))
        return try_decode_bytes(result) if result else None
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 36
# ─────────────────────────────────────────────

BASE36_ALPHABET = string.digits + string.ascii_uppercase

def decode_base36(s: str):
    """Base36 — 0-9 and A-Z (case-insensitive), read as one big-endian integer."""
    try:
        upper = s.upper()
        if not upper or any(c not in BASE36_ALPHABET for c in upper):
            return None
        # Manual loop: int(s, 36) hits Python's int string-length limit on long input
        n = 0
        for c in upper:
            n = n * 36 + BASE36_ALPHABET.index(c)
        if n == 0:
            return None
        return try_decode_bytes(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 100
# ─────────────────────────────────────────────

# Each byte is one emoji: code point U+1F3F7 + byte value (U+1F3F7..U+1F4F6).
BASE100_OFFSET = 0x1F3F7

def _utf8_text(s: str) -> str:
    """File and stdin input arrive as latin-1 (one char per byte). Re-read them
    as UTF-8 when that works; a plain str from the command line is returned as is."""
    try:
        return s.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return s

def decode_base100(s: str):
    """Base100 — one emoji per byte, code point = 0x1F3F7 + byte."""
    try:
        s = _utf8_text(s)
        if not s:
            return None
        out = bytearray()
        for c in s:
            value = ord(c) - BASE100_OFFSET
            if not 0 <= value <= 255:
                return None
            out.append(value)
        return try_decode_bytes(bytes(out))
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 65536
# ─────────────────────────────────────────────

# Reference: qntm/base65536. Each table is a list of inclusive [first, last]
# code point ranges, stored as two characters per range. Table 0 carries 16
# bits per character; table 1 carries 8 bits and may only be the last character.
BASE65536_RANGES = [
    '㐀䳿一黿ꄀꏿꔀꗿ𐘀𐛿𒀀𒋿𓀀𓏿𔐀𔗿𖠀𖧿𠀀𨗿',
    'ᔀᗿ',
]

def _build_base65536():
    table = {}  # character -> (bit count, value)
    for r, ranges in enumerate(BASE65536_RANGES):
        nbits = 16 - 8 * r
        index = 0
        for i in range(0, len(ranges), 2):
            for cp in range(ord(ranges[i]), ord(ranges[i + 1]) + 1):
                # The 16-bit table has its two bytes swapped (reference quirk).
                value = 256 * (index % 256) + (index >> 8) if nbits == 16 else index
                table[chr(cp)] = (nbits, value)
                index += 1
    return table

BASE65536_TABLE = _build_base65536()

def decode_base65536(s: str):
    """Base65536 — 2 bytes per Unicode character, plus one optional final byte."""
    try:
        bits = []
        s = _utf8_text(s)
        for pos, c in enumerate(s):
            nbits, value = BASE65536_TABLE[c]
            if nbits == 8 and pos != len(s) - 1:
                return None
            bits.append(f"{value:0{nbits}b}")
        stream = "".join(bits)
        result = bytes(int(stream[k:k + 8], 2) for k in range(0, len(stream) - 7, 8))
        return try_decode_bytes(result) if result else None
    except Exception:
        return None


# ─────────────────────────────────────────────
# BASE 85 — Z85 (ZeroMQ)
# ─────────────────────────────────────────────

Z85_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"

def decode_z85(s: str):
    """Z85 — 5 characters per 4 bytes (big-endian), ZeroMQ alphabet."""
    try:
        if not s or len(s) % 5:
            return None
        index = {c: i for i, c in enumerate(Z85_ALPHABET)}
        out = bytearray()
        for k in range(0, len(s), 5):
            value = 0
            for c in s[k:k + 5]:
                value = value * 85 + index[c]  # KeyError on invalid character
            if value > 0xFFFFFFFF:
                return None
            out += value.to_bytes(4, "big")
        return try_decode_bytes(bytes(out))
    except Exception:
        return None


# ─────────────────────────────────────────────
# Z-BASE-32
# ─────────────────────────────────────────────

ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769"

def decode_zbase32(s: str):
    """z-base-32 (Zimmermann) — 5 bits per character, MSB first, no padding.
    Leftover bits must be fewer than 5 and zero."""
    try:
        bits = "".join(f"{ZBASE32_ALPHABET.index(c):05b}" for c in s.lower())
        n_bytes, pad = divmod(len(bits), 8)
        if not n_bytes or pad > 4 or bits[n_bytes * 8:].strip("0"):
            return None
        result = bytes(int(bits[k:k + 8], 2) for k in range(0, n_bytes * 8, 8))
        return try_decode_bytes(result)
    except Exception:
        return None


# ─────────────────────────────────────────────
# UUENCODE / XXENCODE
# ─────────────────────────────────────────────

XXENCODE_ALPHABET = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

def _uu_value(c: str):
    """uuencode characters are chr(32..96); 0 is written as a space or backtick."""
    o = ord(c)
    return (o - 32) & 63 if 32 <= o <= 96 else None

def _xx_value(c: str):
    i = XXENCODE_ALPHABET.find(c)
    return i if i >= 0 else None

def _decode_line_codec(s: str, char_value):
    """Shared by uuencode and xxencode. Each line starts with a character giving
    its byte count n, then 4 characters encode every 3 bytes (6 bits each).
    Lines must have exactly the length implied by n. begin/end lines are skipped."""
    out = bytearray()
    for line in s.splitlines():
        if not line.strip() or line.startswith("begin ") or line.strip() == "end":
            continue
        n = char_value(line[0])
        body = line[1:]
        if n is None or len(body) != 4 * ((n + 2) // 3):
            return None
        chunk = bytearray()
        for k in range(0, len(body), 4):
            v = [char_value(c) for c in body[k:k + 4]]
            if None in v:
                return None
            chunk += bytes([
                (v[0] << 2) | (v[1] >> 4),
                ((v[1] & 15) << 4) | (v[2] >> 2),
                ((v[2] & 3) << 6) | v[3],
            ])
        out += chunk[:n]
    return bytes(out) if out else None

def decode_uuencode(s: str):
    """uuencode (Unix-to-Unix encoding, as in mail and Usenet)."""
    try:
        result = _decode_line_codec(s, _uu_value)
        return try_decode_bytes(result) if result else None
    except Exception:
        return None

def decode_xxencode(s: str):
    """xxencode — like uuencode, with the alphabet +-0-9A-Za-z."""
    try:
        result = _decode_line_codec(s, _xx_value)
        return try_decode_bytes(result) if result else None
    except Exception:
        return None


# ─────────────────────────────────────────────
# MAIN ENGINE
# ─────────────────────────────────────────────

DECODERS = [
    # (Display name, decoder function)
    ("Base32 Standard",   decode_base32_standard),
    ("Base32 Hex",        decode_base32_hex),
    ("Base32 Crockford",  decode_base32_crockford),
    ("Base45",            decode_base45),
    ("Base58 Bitcoin",    decode_base58_bitcoin),
    ("Base58 Flickr",     decode_base58_flickr),
    ("Base58 Ripple",     decode_base58_ripple),
    ("Base62",            decode_base62),
    ("Base64 Standard",   decode_base64_standard),
    ("Base64 URL-safe",   decode_base64_urlsafe),
    ("Base64 MIME",       decode_base64_mime),
    ("Base85 Ascii85",    decode_base85_ascii85),
    ("Base85 RFC1924",    decode_base85_rfc1924),
    ("Base85 Plain",      decode_base85_plain),
    ("Base91",            decode_base91),
    ("Base92",            decode_base92),
    ("Base122",           decode_base122),
    ("Base36",            decode_base36),
    ("Base100",           decode_base100),
    ("Base65536",         decode_base65536),
    ("Z85",               decode_z85),
    ("z-base-32",         decode_zbase32),
    ("uuencode",          decode_uuencode),
    ("xxencode",          decode_xxencode),
]

COLORS = {
    "green":  "\033[92m",
    "cyan":   "\033[96m",
    "yellow": "\033[93m",
    "red":    "\033[91m",
    "bold":   "\033[1m",
    "reset":  "\033[0m",
}

def cprint(color: str, text: str):
    print(f"{COLORS.get(color, '')}{text}{COLORS['reset']}")


def decode_all(encoded: str, full: bool = False):
    cprint("bold", f"\n{'═'*60}")
    if full:
        cprint("cyan", f"  Input string : {encoded}")
    else:
        cprint("cyan",  f"  Input string : {encoded[:80]}{'...' if len(encoded) > 80 else ''}")
    cprint("bold", f"{'═'*60}\n")

    found = 0
    seen_results = set()  # Avoid displaying duplicate results

    for name, func in DECODERS:
        result = func(encoded)

        if result is not None and is_printable(result):
            # Deduplicate (Base64 Standard and MIME often yield the same result)
            if result in seen_results:
                continue
            seen_results.add(result)

            found += 1
            cprint("green", f"  ✓ {name}")
            if full:
                cprint("yellow", f"    → {result}")
            else:
                cprint("yellow", f"    → {result[:200]}{'...' if len(result) > 200 else ''}")
            print()

    if found == 0:
        cprint("red", "  ✗ No valid decoding found.\n")
        cprint("yellow", "  Tips:")
        print("    • Make sure the input string is complete (not truncated)")
        print("    • The data may be raw binary (non-textual)")
        print("    • The encoding used may not be supported by this tool\n")
    else:
        cprint("bold", f"  → {found} result(s) found\n")


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

HELP = """\
Multi-Base Decoder — auto-decode a string across 24 baseXX variants.

Usage:
  baseXX.py <encoded_string>     decode the given string
  baseXX.py -f <file>            decode the contents of a file
  baseXX.py -                    decode data piped on stdin (explicit)
  baseXX.py                      interactive prompt (or read from a pipe)
  cat file | baseXX.py           decode data piped on stdin
  baseXX.py -h | --help          show this help
  add --full to any form above   print the whole decoded text (default: 200 chars)

Tries Base32/36/45/58/62/64/85/91/92/100/122/65536, z-base-32, Z85, uu/xxencode
and their variants, and prints every result that decodes to mostly-printable text.
"""

def load_input(raw: bytes) -> str:
    """Strip surrounding ASCII whitespace, then map each byte to one character
    (latin-1) so raw binary input such as Base122 is read byte for byte."""
    return raw.strip(b" \t\r\n\x0b\x0c").decode("latin-1")

def interactive(full: bool = False):
    cprint("bold", "\n  ╔═══════════════════════════════════╗")
    cprint("bold", "  ║        Multi-Base Decoder         ║")
    cprint("bold", "  ║  Base32 .. Base65536 · 24 codecs  ║")
    cprint("bold", "  ╚═══════════════════════════════════╝")
    print("\n  Type 'quit' to exit.\n")
    while True:
        try:
            user_input = input("  Enter encoded string: ").strip()
            if user_input.lower() in ("quit", "exit", "q"):
                cprint("cyan", "\n  Goodbye!\n")
                break
            if user_input:
                decode_all(user_input, full)
        except (KeyboardInterrupt, EOFError):
            cprint("cyan", "\n\n  Goodbye!\n")
            break


def argv_text(arg: str) -> str:
    """Arguments that are not valid UTF-8 are read as latin-1 bytes, like file input."""
    try:
        arg.encode("utf-8")
        return arg
    except UnicodeEncodeError:
        return os.fsencode(arg).decode("latin-1")


if __name__ == "__main__":
    # Never crash on a character the terminal cannot show: print it escaped instead.
    sys.stdout.reconfigure(errors="backslashreplace")
    args = [argv_text(a) for a in sys.argv[1:]]
    full = "--full" in args  # print the whole result, not the first 200 chars
    args = [a for a in args if a != "--full"]
    if args and args[0] in ("-h", "--help"):
        print(HELP)
    elif args and args[0] in ("-f", "--file"):
        if len(args) != 2:
            print("baseXX: usage: baseXX.py -f <file>", file=sys.stderr)
            sys.exit(2)
        try:
            with open(args[1], "rb") as fh:
                decode_all(load_input(fh.read()), full)
        except OSError as e:
            print(f"baseXX: cannot read {args[1]}: {e.strerror}", file=sys.stderr)
            sys.exit(1)
    elif args == ["-"]:
        # Explicit stdin: baseXX.py -  (e.g. cat file | baseXX.py -)
        decode_all(load_input(sys.stdin.buffer.read()), full)
    elif args:
        # Command-line argument mode (strip stray whitespace / trailing newline)
        decode_all(args[0].strip(), full)
    elif not sys.stdin.isatty():
        # Data piped on stdin
        data = load_input(sys.stdin.buffer.read())
        if data:
            decode_all(data, full)
    else:
        interactive(full)
