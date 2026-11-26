"""Round-trip tests for baseXX: encode a known plaintext with a reference
encoder, then assert the matching decoder recovers it. Pure stdlib; run with
`pytest` from the repo root."""
import base64
import binascii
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


def b122enc(data):
    # Split the bits into 7-bit chunks (last one zero-padded). A chunk that is
    # an illegal byte becomes a 2-byte codeword: 0xC0|index<<2|bit6 then
    # 0x80|low6, carrying the next chunk as its data. Returned as latin-1 text.
    ILLEGAL = [0x00, 0x0A, 0x0D, 0x22, 0x26, 0x5C]
    bits = "".join(f"{byte:08b}" for byte in data)
    bits += "0" * (-len(bits) % 7)
    chunks = [int(bits[i:i + 7], 2) for i in range(0, len(bits), 7)]

    def pair(idx, d):
        return bytes([0xC0 | (idx << 2) | (d >> 6), 0x80 | (d & 0x3F)])

    out = bytearray()
    i = 0
    while i < len(chunks):
        c = chunks[i]
        if c in ILLEGAL:
            if i + 1 < len(chunks):
                out += pair(ILLEGAL.index(c), chunks[i + 1])
                i += 2
            else:
                out += pair(7, c)  # idx 7: no escaped byte, just data
                i += 1
        else:
            out.append(c)
            i += 1
    return out.decode("latin-1")


def b100enc(data):
    return "".join(chr(0x1F3F7 + b) for b in data)


def b36enc(data):
    A = string.digits + string.ascii_uppercase
    n = int.from_bytes(data, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 36)
        out = A[r] + out
    return out


def z85enc(data):
    A = ("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
         ".-:+=^!/*?&<>()[]{}@%$#")
    out = ""
    for i in range(0, len(data), 4):
        v = int.from_bytes(data[i:i + 4], "big")
        digits = []
        for _ in range(5):
            v, r = divmod(v, 85)
            digits.append(A[r])
        out += "".join(reversed(digits))
    return out


def zb32enc(data):
    A = "ybndrfg8ejkmcpqxot1uwisza345h769"
    bits = "".join(f"{b:08b}" for b in data)
    bits += "0" * (-len(bits) % 5)
    return "".join(A[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))


def uuenc(data):
    # binascii is an independent implementation of the uuencode line format
    return "".join(binascii.b2a_uu(data[i:i + 45]).decode()
                   for i in range(0, len(data), 45))


def xxenc(data):
    A = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    out = ""
    for i in range(0, len(data), 45):
        chunk = data[i:i + 45]
        line = A[len(chunk)]
        padded = chunk + b"\x00" * (-len(chunk) % 3)
        for j in range(0, len(padded), 3):
            b0, b1, b2 = padded[j:j + 3]
            vals = [b0 >> 2, ((b0 & 3) << 4) | (b1 >> 4),
                    ((b1 & 15) << 2) | (b2 >> 6), b2 & 63]
            line += "".join(A[v] for v in vals)
        out += line + "\n"
    return out


# Base65536 ranges, copied from qntm/base65536 (independent of the tool's table)
B65536_16 = '㐀䳿一黿ꄀꏿꔀꗿ𐘀𐛿𒀀𒋿𓀀𓏿𔐀𔗿𖠀𖧿𠀀𨗿'
B65536_8 = 'ᔀᗿ'


def _b65536_table():
    enc = {}
    idx = 0
    for k in range(0, len(B65536_16), 2):
        for cp in range(ord(B65536_16[k]), ord(B65536_16[k + 1]) + 1):
            z = 256 * (idx % 256) + (idx >> 8)  # bytes swapped in the reference
            enc[(16, z)] = chr(cp)
            idx += 1
    idx = 0
    for k in range(0, len(B65536_8), 2):
        for cp in range(ord(B65536_8[k]), ord(B65536_8[k + 1]) + 1):
            enc[(8, idx)] = chr(cp)
            idx += 1
    return enc


def b65536enc(data):
    enc = _b65536_table()
    out = ""
    for i in range(0, len(data) - 1, 2):
        out += enc[(16, (data[i] << 8) | data[i + 1])]
    if len(data) % 2:
        out += enc[(8, data[-1])]
    return out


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
    ("base122",         b122enc(PT),                          B.decode_base122),
    ("base36",          b36enc(PT),                           B.decode_base36),
    ("base100",         b100enc(PT),                          B.decode_base100),
    ("base65536",       b65536enc(PT),                        B.decode_base65536),
    ("z85",             z85enc(PT),                           B.decode_z85),
    ("zbase32",         zb32enc(PT),                          B.decode_zbase32),
    ("uuencode",        uuenc(PT),                            B.decode_uuencode),
    ("xxencode",        xxenc(PT),                            B.decode_xxencode),
]


@pytest.mark.parametrize("name,encoded,decoder", CASES, ids=[c[0] for c in CASES])
def test_round_trip(name, encoded, decoder):
    assert decoder(encoded) == PT.decode()


def test_base58_preserves_leading_zeros():
    data = b"\x00\x00Hi"
    encoded = b58enc(data, B.BASE58_BITCOIN)
    assert B.decode_base58_bitcoin(encoded) == data.decode()


def test_base122_escapes_every_illegal_byte():
    # all six illegal bytes, in several positions, including adjacent ones
    data = b"a\x00b\nc\rd\"e&f\\g\\\\&\"\x00"
    assert B.decode_base122(b122enc(data)) == data.decode()


def test_base122_handles_trailing_escape():
    # 7 bytes = 56 bits = 8 full chunks, and the last one (0x0A) is illegal
    # with nothing after it, so it takes the idx-7 codeword path
    data = b"abcdef\n"
    assert B.decode_base122(b122enc(data)) == data.decode()


def test_base64_mime_matches_standard():
    encoded = base64.b64encode(PT).decode()
    assert B.decode_base64_mime(encoded) == PT.decode()


def test_invalid_input_returns_none():
    # characters outside every base-58 alphabet must not raise, just fail
    assert B.decode_base58_bitcoin("0OIl") is None  # 0,O,I,l excluded from Bitcoin


def test_is_printable_threshold():
    assert B.is_printable("Hello World!")
    assert not B.is_printable("\x00\x01\x02\x03\x04")


# ─── new codecs: known answers, binary data, invalid input ─────────────────────

NEW_DECODERS = [
    B.decode_base36, B.decode_base100, B.decode_base65536, B.decode_z85,
    B.decode_zbase32, B.decode_uuencode, B.decode_xxencode,
]


def test_base65536_known_answer():
    # vector from the qntm/base65536 README
    assert B.decode_base65536("驨ꍬ啯𒁷ꍲᕤ") == "hello world"
    assert b65536enc(b"hello world") == "驨ꍬ啯𒁷ꍲᕤ"


def test_base65536_table_size():
    assert len(B.BASE65536_TABLE) == 65536 + 256


def test_base65536_all_bytes_round_trip():
    data = bytes(range(256))
    assert B.decode_base65536(b65536enc(data)) == B.try_decode_bytes(data)


def test_base65536_rejects_8bit_char_not_last():
    enc = b65536enc(b"abc")  # 16-bit char, then 8-bit char
    assert B.decode_base65536(enc[::-1]) is None


def test_z85_known_answer():
    # vector from the ZeroMQ RFC 32 specification
    raw = bytes.fromhex("864FD26FB559F75B")
    assert B.decode_z85("HelloWorld") == B.try_decode_bytes(raw)


def test_z85_rejects_bad_input():
    assert B.decode_z85("Hell") is None          # length not a multiple of 5
    assert B.decode_z85("Hell ") is None         # space not in alphabet
    assert B.decode_z85("#####") is None         # value above 0xFFFFFFFF


def test_base36_rejects_bad_input():
    assert B.decode_base36("hello world") is None
    assert B.decode_base36("") is None
    assert B.decode_base36("0") is None          # zero has no bytes


def test_base36_long_input_is_not_lost():
    # longer than Python's int(str) digit limit (4300 digits on 3.11+)
    data = b"\x01" + bytes(range(256)) * 20
    assert B.decode_base36(b36enc(data)) == B.try_decode_bytes(data)


def test_base36_is_case_insensitive():
    assert B.decode_base36("3e") == B.decode_base36("3E")


def test_base100_from_file_bytes():
    # file/stdin input is latin-1 text: the UTF-8 emoji bytes arrive one per char
    text = b100enc(b"bronco{ok}")
    assert B.decode_base100(text.encode("utf-8").decode("latin-1")) == "bronco{ok}"


def test_base65536_from_file_bytes():
    text = b65536enc(b"hello world")
    assert B.decode_base65536(text.encode("utf-8").decode("latin-1")) == "hello world"


def test_base100_rejects_out_of_range():
    assert B.decode_base100("a") is None
    assert B.decode_base100(chr(0x1F3F7 + 256)) is None
    assert B.decode_base100("") is None


def test_zbase32_rejects_bad_input():
    assert B.decode_zbase32("hello world") is None   # space
    assert B.decode_zbase32("v") is None             # 'v' not in the alphabet
    assert B.decode_zbase32("y") is None             # 5 bits: no whole byte
    assert B.decode_zbase32("yn") is None            # leftover bits not zero


def test_zbase32_leftover_zero_bits_ok():
    assert B.decode_zbase32("yy") == "\x00"


def test_uuencode_known_answer_with_headers():
    text = "begin 644 cat.txt\n" + binascii.b2a_uu(b"cat").decode() + "end\n"
    assert B.decode_uuencode(text) == "cat"


def test_uuencode_multiline_round_trip():
    data = bytes(range(100))  # three lines: 45 + 45 + 10 bytes
    assert B.decode_uuencode(uuenc(data)) == B.try_decode_bytes(data)


def test_uuencode_rejects_wrong_line_length():
    good = uuenc(b"cat").rstrip("\n")  # "#8V%T"
    assert B.decode_uuencode(good) == "cat"
    assert B.decode_uuencode(good[:-1]) is None  # one character missing


def test_xxencode_multiline_round_trip():
    data = bytes(range(100))
    assert B.decode_xxencode(xxenc(data)) == B.try_decode_bytes(data)


def test_xxencode_rejects_char_outside_alphabet():
    assert B.decode_xxencode("#" + "ABCD") is None


def test_full_output_is_not_truncated(capsys):
    text = "a" * 300
    B.decode_all(b64enc_text(text), full=True)
    assert text in capsys.readouterr().out


def test_default_output_is_truncated(capsys):
    text = "a" * 300
    B.decode_all(b64enc_text(text), full=False)
    out = capsys.readouterr().out
    assert text not in out and "..." in out


def b64enc_text(text):
    return base64.b64encode(text.encode()).decode()


@pytest.mark.parametrize("text", ["Hello World!", "The quick brown fox", "ir0nx{flag}"])
def test_plain_text_is_not_decoded_by_new_codecs(text):
    # prose must not produce output from the new decoders (filtering)
    for decoder in NEW_DECODERS:
        assert decoder(text) is None, decoder.__name__
    assert not B.is_printable("")


# ─── command-line behaviour (run the real script in a subprocess) ───────────────

import subprocess

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "baseXX.py")


def run_cli(*args, stdin=b""):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    return subprocess.run([sys.executable, SCRIPT, *args], input=stdin,
                          capture_output=True, env=env, timeout=60)


def plain(out: bytes) -> str:
    return out.decode("utf-8", "replace").replace("\x1b", "")


def test_cli_file_base122(tmp_path):
    f = tmp_path / "flag.txt"
    f.write_bytes(b122enc(b"ir0nx{cli_ok}").encode("latin-1") + b"\n")
    r = run_cli("-f", str(f))
    assert r.returncode == 0
    assert "✓ Base122" in plain(r.stdout) and "ir0nx{cli_ok}" in plain(r.stdout)


def test_cli_stdin_dash_and_pipe():
    data = b122enc(b"ir0nx{stdin}").encode("latin-1")
    for args in (["-"], []):
        r = run_cli(*args, stdin=data + b"\n")
        assert "ir0nx{stdin}" in plain(r.stdout), args


def test_cli_full_flag_in_any_position(tmp_path):
    text = "x" * 300
    f = tmp_path / "long.txt"
    f.write_bytes(base64.b64encode(text.encode()))
    for args in (["--full", "-f", str(f)], ["-f", str(f), "--full"]):
        r = run_cli(*args)
        assert text in plain(r.stdout), args


def test_cli_missing_file_reports_error(tmp_path):
    r = run_cli("-f", str(tmp_path / "nope.txt"))
    assert r.returncode == 1
    assert b"cannot read" in r.stderr and b"Traceback" not in r.stderr


def test_cli_directory_reports_error(tmp_path):
    r = run_cli("-f", str(tmp_path))
    assert r.returncode == 1
    assert b"cannot read" in r.stderr and b"Traceback" not in r.stderr


def test_cli_flag_without_path_is_usage_error():
    r = run_cli("-f")
    assert r.returncode == 2
    assert b"usage" in r.stderr


def test_cli_empty_file_does_not_crash(tmp_path):
    f = tmp_path / "empty.txt"
    f.write_bytes(b"  \n\t\n")
    r = run_cli("-f", str(f))
    assert r.returncode == 0 and b"Traceback" not in r.stderr
    assert "No valid decoding" in plain(r.stdout)


def test_cli_non_utf8_argument_does_not_crash():
    # raw bytes in argv that are not valid UTF-8
    r = subprocess.run([sys.executable, SCRIPT, b"\xff\xfe\x80"],
                       capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
    assert r.returncode == 0 and b"Traceback" not in r.stderr
