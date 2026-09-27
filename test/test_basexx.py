"""Round-trip tests for baseXX: encode a known plaintext with a reference
encoder, then assert the matching decoder recovers it. Pure stdlib; run with
`pytest` from the repo root."""
import base64
import os
import string
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import baseXX as B

PT = b"Hello World!"


# ─── reference encoders (independent of the tool's decoders) ───────────────────

def b58enc(data, alphabet):
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = alphabet[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return alphabet[0] * pad + out


def b62enc(data):
    A = string.digits + string.ascii_uppercase + string.ascii_lowercase
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 62)
        out = A[r] + out
    return out or A[0]


def b45enc(data):
    A = B.BASE45_ALPHABET
    out = ""
    for i in range(0, len(data), 2):
        chunk = data[i:i + 2]
        if len(chunk) == 2:
            x = chunk[0] * 256 + chunk[1]
            e, x = divmod(x, 45 * 45)
            d, c = divmod(x, 45)
            out += A[c] + A[d] + A[e]
        else:
            d, c = divmod(chunk[0], 45)
            out += A[c] + A[d]
    return out


def b91enc(data):
    A = B.BASE91_ALPHABET
    b = n = 0
    out = ""
    for byte in data:
        b |= byte << n
        n += 8
        if n > 13:
            v = b & 8191
            if v > 88:
                b >>= 13
                n -= 13
            else:
                v = b & 16383
                b >>= 14
                n -= 14
            out += A[v % 91] + A[v // 91]
    if n:
        out += A[b % 91]
        if n > 7 or b > 90:
            out += A[b // 91]
    return out


def b92enc(data):
    C = B.BASE92_CHARS
    bits = "".join(f"{byte:08b}" for byte in data)
    out = ""
    i = 0
    while i + 13 <= len(bits):
        val = int(bits[i:i + 13], 2)
        out += C[val // 91] + C[val % 91]
        i += 13
    rem = bits[i:]
    if rem:
        if len(rem) <= 6:
            out += C[int(rem.ljust(6, "0"), 2)]
        else:
            val = int(rem.ljust(13, "0"), 2)
            out += C[val // 91] + C[val % 91]
    return out


def crockford_enc(data):
    std = base64.b32encode(data).decode().rstrip("=")
    STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    CRO = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    return std.translate(str.maketrans(STD, CRO))


def b32hex_enc(data):
    # base64.b32hexencode only exists on Python 3.10+, so build it by hand:
    # encode standard base32, then map the A-Z2-7 alphabet onto 0-9A-V.
    std = base64.b32encode(data).decode()
    STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    HEX = "0123456789ABCDEFGHIJKLMNOPQRSTUV"
    return std.translate(str.maketrans(STD, HEX))


# ─── round-trip cases: (name, encoded string, decoder) ─────────────────────────

CASES = [
    ("base32_standard", base64.b32encode(PT).decode(),        B.decode_base32_standard),
    ("base32_hex",      b32hex_enc(PT),                       B.decode_base32_hex),
    ("base32_crockford", crockford_enc(PT),                   B.decode_base32_crockford),
    ("base45",          b45enc(PT),                           B.decode_base45),
    ("base58_bitcoin",  b58enc(PT, B.BASE58_BITCOIN),         B.decode_base58_bitcoin),
    ("base58_flickr",   b58enc(PT, B.BASE58_FLICKR),          B.decode_base58_flickr),
    ("base58_ripple",   b58enc(PT, B.BASE58_RIPPLE),          B.decode_base58_ripple),
    ("base62",          b62enc(PT),                           B.decode_base62),
    ("base64_standard", base64.b64encode(PT).decode(),        B.decode_base64_standard),
    ("base64_urlsafe",  base64.urlsafe_b64encode(PT).decode(), B.decode_base64_urlsafe),
    ("base85_plain",    base64.a85encode(PT).decode(),        B.decode_base85_plain),
    ("base85_rfc1924",  base64.b85encode(PT).decode(),        B.decode_base85_rfc1924),
    ("base91",          b91enc(PT),                           B.decode_base91),
    ("base92",          b92enc(PT),                           B.decode_base92),
]


@pytest.mark.parametrize("name,encoded,decoder", CASES, ids=[c[0] for c in CASES])
def test_round_trip(name, encoded, decoder):
    assert decoder(encoded) == PT.decode()


def test_base58_preserves_leading_zeros():
    data = b"\x00\x00Hi"
    encoded = b58enc(data, B.BASE58_BITCOIN)
    assert B.decode_base58_bitcoin(encoded) == data.decode()


def test_base64_mime_matches_standard():
    encoded = base64.b64encode(PT).decode()
    assert B.decode_base64_mime(encoded) == PT.decode()


def test_invalid_input_returns_none():
    # characters outside every base-58 alphabet must not raise, just fail
    assert B.decode_base58_bitcoin("0OIl") is None  # 0,O,I,l excluded from Bitcoin


def test_is_printable_threshold():
    assert B.is_printable("Hello World!")
    assert not B.is_printable("\x00\x01\x02\x03\x04")
    assert not B.is_printable("")
