#!/usr/bin/env python3
"""
Multi-Base Decoder
Attempts to decode an encoded string using Base32, Base45, Base58,
Base62, Base64, Base85, Base91, Base92 and their variants.
"""

import base64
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


def decode_all(encoded: str):
    cprint("bold", f"\n{'═'*60}")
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
Multi-Base Decoder — auto-decode a string across 16 baseXX variants.

Usage:
  baseXX.py <encoded_string>     decode the given string
  baseXX.py                      interactive prompt (or read from a pipe)
  cat file | baseXX.py           decode data piped on stdin
  baseXX.py -h | --help          show this help

Tries Base32/45/58/62/64/85/91/92 and their variants, and prints every
result that decodes to mostly-printable text.
"""

def interactive():
    cprint("bold", "\n  ╔══════════════════════════════╗")
    cprint("bold", "  ║     Multi-Base Decoder       ║")
    cprint("bold", "  ║  Base32/45/58/62/64/85/91/92 ║")
    cprint("bold", "  ╚══════════════════════════════╝")
    print("\n  Type 'quit' to exit.\n")
    while True:
        try:
            user_input = input("  Enter encoded string: ").strip()
            if user_input.lower() in ("quit", "exit", "q"):
                cprint("cyan", "\n  Goodbye!\n")
                break
            if user_input:
                decode_all(user_input)
        except (KeyboardInterrupt, EOFError):
            cprint("cyan", "\n\n  Goodbye!\n")
            break


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help"):
        print(HELP)
    elif args:
        # Command-line argument mode (strip stray whitespace / trailing newline)
        decode_all(args[0].strip())
    elif not sys.stdin.isatty():
        # Data piped on stdin
        data = sys.stdin.read().strip()
        if data:
            decode_all(data)
    else:
        interactive()
