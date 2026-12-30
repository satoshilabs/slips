#!/usr/bin/env python3
"""Generate the SLIP-0028 test vectors.

Prints every value listed in the "Test vectors" section of slip-0028.md.
With --check, also verifies that each value appears verbatim in slip-0028.md.

Self-contained: no third-party dependencies.
"""

import hashlib
import os
import sys

# --- Keccak-256 (original Keccak padding, as used by Ethereum) ---------------

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data):
    rate = 136
    m = bytearray(data) + b"\x01"
    m += b"\x00" * (-len(m) % rate)
    m[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(m), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(m[off + 8 * i:off + 8 * i + 8], "little")
        a = _keccak_f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

# --- Deterministic CBOR (RFC 8949, Section 4.2.1) ----------------------------


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise ValueError("argument too large")


def cbor(x):
    """Encode x; integers >= 2^64 become uint256 (tag 2 over a minimal byte string)."""
    if x is None:
        return b"\xf6"
    if x is True:
        return b"\xf5"
    if x is False:
        return b"\xf4"
    if isinstance(x, int):
        if x < 0 or x >= 1 << 256:
            raise ValueError("integer out of uint256 range")
        if x < 1 << 64:
            return _head(0, x)
        b = x.to_bytes((x.bit_length() + 7) // 8, "big")
        return b"\xc2" + _head(2, len(b)) + b
    if isinstance(x, bytes):
        return _head(2, len(x)) + x
    if isinstance(x, str):
        b = x.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(x, list):
        return _head(4, len(x)) + b"".join(cbor(i) for i in x)
    raise TypeError(type(x))


def statement(entries):
    """A statement is its entries sorted by their deterministic CBOR bytes."""
    encoded = sorted(cbor(e) for e in entries)
    assert len(set(encoded)) == len(encoded), "duplicate entries"
    return _head(4, len(encoded)) + b"".join(encoded)


def sha256(b):
    return hashlib.sha256(b).digest()


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def length_prefixed(b):
    return compact_size(len(b)) + b


DOMAIN = b"SL\x28A"  # h'534c2841'


def verification_context(nonce, binding, method_context):
    return cbor([nonce, binding, method_context])


def attestation_hash_preimage(method, attester, vc, stmt):
    # stmt is already encoded; splice it in as the last array element.
    return _head(4, 5) + cbor(DOMAIN) + cbor(method) + cbor(attester) + cbor(sha256(vc)) + stmt


# --- Vectors -----------------------------------------------------------------

NONCE = bytes(range(16))

BITCOIN = [1, bytes.fromhex("000000000019d6689c085ae165831e93")]
ETHEREUM = [0, b"\x01"]
ARBITRUM_ONE = [0, bytes.fromhex("a4b1")]

P = b"\x22" * 20
R = b"\x11" * 20
METHOD = 0x80000001
ATTESTER = b"\x44" * 32


def generate():
    out = []

    def emit(label, value):
        out.append((label, value))

    # Bitcoin payloadHash: one zero-value output with script 6a at absolute vout.
    for vout in (0, 1):
        payload = cbor([BITCOIN, b"", [[vout, 0, b"\x6a"]]])
        emit(f"bip122 vout={vout} [chain, from, outputs]", payload.hex())
        emit(f"bip122 vout={vout} payloadHash", sha256(payload).hex())
        if vout == 0:
            vc = verification_context(NONCE, [0, sha256(payload)], None)
            assert len(vc) == 55
            emit("bip122 vout=0 verificationContext (55B)", vc.hex())

    # Chain encodings.
    emit("Ethereum chain", cbor(ETHEREUM).hex())
    emit("Arbitrum One chain", cbor(ARBITRUM_ONE).hex())

    # 3-entry statement: codeState = 0, history = true, send exact 10^18 wei.
    stmt = statement([
        [0x83, ETHEREUM, R, 0],
        [0x84, ETHEREUM, "", R, True],
        [0x01, ETHEREUM, "", 0, 10**18, R],
    ])
    assert len(stmt) == 98
    emit("statement (98B)", stmt.hex())

    # SLIP-0024 memoType = 5 prefix: memoType || lp(chain) || compactSize(len(statement)).
    memo = (5).to_bytes(4, "little") + length_prefixed(cbor(ETHEREUM)) + length_prefixed(stmt)
    prefix = memo[:-len(stmt)]
    emit("SLIP-0024 memoType = 5 prefix (before statement)", prefix.hex())

    # End-to-end EVM payload-bound attestation: P sends 10^18 wei to R, empty calldata.
    calldata = b""
    calldata_digest = keccak256(len(calldata).to_bytes(32, "big") + calldata)
    emit("empty calldataDigest", calldata_digest.hex())
    payload = cbor([ETHEREUM, P, [[10**18, R, calldata_digest]]])
    assert len(payload) == 92
    emit("evm [chain, from, outputs] (92B)", payload.hex())
    payload_hash = sha256(payload)
    emit("evm payloadHash", payload_hash.hex())
    vc = verification_context(NONCE, [0, payload_hash], None)
    assert len(vc) == 55
    emit("evm verificationContext (55B)", vc.hex())
    emit("evm SHA256(verificationContext)", sha256(vc).hex())
    preimage = attestation_hash_preimage(METHOD, ATTESTER, vc, stmt)
    assert len(preimage) == 177 and preimage.endswith(stmt)
    emit("attestationHash preimage prefix (before statement)", preimage[:-len(stmt)].hex())
    emit("attestationHash", sha256(preimage).hex())

    # uint256 encoding validation cases.
    assert cbor(2**64).hex() == "c249010000000000000000"
    emit("uint256 2^64", cbor(2**64).hex())
    assert cbor(1) != bytes.fromhex("c24101")  # #6.2 encoding of 1 is non-preferred
    emit("non-preferred #6.2 encoding of 1 (reject)", "c24101")

    return out


def main():
    check = "--check" in sys.argv[1:]
    vectors = generate()
    width = max(len(label) for label, _ in vectors)
    for label, value in vectors:
        print(f"{label:<{width}}  {value}")
    if check:
        spec = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "slip-0028.md")
        with open(spec, encoding="utf-8") as f:
            text = f.read()
        missing = [label for label, value in vectors if value not in text]
        for label in missing:
            print(f"MISSING in slip-0028.md: {label}", file=sys.stderr)
        if missing:
            sys.exit(1)
        print(f"OK: all {len(vectors)} values found in slip-0028.md")


if __name__ == "__main__":
    main()
