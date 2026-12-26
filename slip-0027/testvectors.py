#!/usr/bin/env python3
"""Generates the SLIP 27 test vectors (vectors.json).

The input values need only the Python standard library. The public key hashes
additionally need:

    pip install dilithium-py==1.5.1 kyber-py==1.2.0 slh-dsa==0.2.5

Public key hashes are generated for ML-DSA, ML-KEM, SLH-DSA and ZPQ-B2SB-160.
They are omitted for XMSS, XMSS^MT and LMS.

Usage:

    python3 testvectors.py > vectors.json
"""

import hashlib
import hmac
import itertools
import json
import re
import struct

# BIP 39 seed of the mnemonic "all all all all all all all all all all all all"
# with an empty passphrase. Also the master secret of the SLIP 21 test vectors.
MASTER_SECRET = bytes.fromhex(
    "c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f"
    "74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8"
)

# Scheme registry: scheme label with braces, input labels, lengths in bytes.
REGISTRY = [
    ("ML-DSA-{44,65,87}", ["seed"], [32]),
    ("ML-KEM-{512,768,1024}", ["d", "z"], [32, 32]),
    ("SLH-DSA-{SHA2,SHAKE}-128{s,f}", ["SK.seed", "SK.prf", "PK.seed"], [16] * 3),
    ("SLH-DSA-{SHA2,SHAKE}-192{s,f}", ["SK.seed", "SK.prf", "PK.seed"], [24] * 3),
    ("SLH-DSA-{SHA2,SHAKE}-256{s,f}", ["SK.seed", "SK.prf", "PK.seed"], [32] * 3),
    ("XMSS-{SHA2,SHAKE256}_{10,16,20}_256", ["S_XMSS", "SK_PRF", "SEED"], [32] * 3),
    ("XMSS-{SHA2,SHAKE256}_{10,16,20}_192", ["S_XMSS", "SK_PRF", "SEED"], [24] * 3),
    (
        "XMSSMT-{SHA2,SHAKE256}_{20/2,20/4,40/2,40/4,40/8,60/3,60/6,60/12}_256",
        ["S_XMSS", "SK_PRF", "SEED"],
        [32] * 3,
    ),
    (
        "XMSSMT-{SHA2,SHAKE256}_{20/2,20/4,40/2,40/4,40/8,60/3,60/6,60/12}_192",
        ["S_XMSS", "SK_PRF", "SEED"],
        [24] * 3,
    ),
    ("LMS_{SHA256,SHAKE}_M32_H{5,10,15,20,25}_W{1,2,4,8}", ["I", "SEED"], [16, 32]),
    ("LMS_{SHA256,SHAKE}_M24_H{5,10,15,20,25}_W{1,2,4,8}", ["I", "SEED"], [16, 24]),
    ("ZPQ-B2SB-160-{REGULAR,HIGH-VOLUME}", ["K", "S"], [40, 20]),
]


def expand_braces(label):
    """Returns the scheme labels described by a scheme label with braces."""
    parts = re.split(r"\{([^}]*)\}", label)
    fixed, choices = parts[0::2], [p.split(",") for p in parts[1::2]]
    for choice in itertools.product(*choices):
        yield "".join(a + b for a, b in zip(fixed, choice + ("",)))


SCHEMES = {
    scheme: (input_labels, lengths)
    for label, input_labels, lengths in REGISTRY
    for scheme in expand_braces(label)
}


# SLIP 21


def master_node(master_secret):
    return hmac.new(b"Symmetric key seed", master_secret, hashlib.sha512).digest()


def child_node(node, label):
    return hmac.new(node[:32], b"\x00" + label.encode("ascii"), hashlib.sha512).digest()


def key(node):
    return node[32:]


def node_at(path):
    node = master_node(MASTER_SECRET)
    for label in path:
        node = child_node(node, label)
    return node


# SLIP 27


def input_values(path, scheme):
    """Derives the input values of the key pair at the given path."""
    assert path.count(scheme) == 1
    input_labels, lengths = SCHEMES[scheme]
    values = {}
    for label, length in zip(input_labels, lengths):
        # An input value longer than 32 bytes is derived in blocks.
        blocks = [[str(i)] for i in range((length + 31) // 32)] if length > 32 else [[]]
        values[label] = b"".join(key(node_at(path + [label] + b)) for b in blocks)[:length]
    return values


# Key generation of the schemes


# ZPQ-B2SB-160 (ZIP 274): BLAKE2b-512 of the parameter block P, which ZIP 333
# pins, and the heights of the top tree.
BONSAI_PARAMETER_HASH = bytes.fromhex(
    "edf0bd5e5b93b2839f6da2094599800ae7c964a6c3e366dc357a8a1d2bce8907"
    "b64afd357038e3baad5daeba66cb9a457399ce166d23bcb9a26c48f7df1a3e8a"
)
BONSAI_TOP_HEIGHT = 16
BONSAI_REGULAR_HEIGHT = 9
BONSAI_WOTS_CHAINS = 53
BONSAI_WOTS_STEPS = 7


def bonsai_public_key(k, s, mode):
    """ZPQ-B2SB-160 key generation: the 40-byte public key from K, S and the
    mode (0 regular, 1 high-volume), as in ZIP 274, "Key generation"."""

    def secret(role):
        mac = hashlib.blake2b(bytes([mode, role]) + BONSAI_PARAMETER_HASH, key=k)
        return mac.digest()[:20]

    def address(kind, first, second, third):
        # Layer 2, tree 0: the top tree.
        return struct.pack(">BQBIII", 2, 0, kind, first, second, third)

    small = hashlib.blake2s(s + bytes(44))  # F and H
    large = hashlib.blake2b(s + bytes(108))  # T

    def tree_hash(prefix, adrs, *values):
        state = prefix.copy()
        state.update(adrs)
        for value in values:
            state.update(value)
        return state.digest()[:20]

    sk_seed, sk_prf = secret(0), secret(1)

    def leaf(index):
        ends = []
        for chain in range(BONSAI_WOTS_CHAINS):
            value = tree_hash(small, address(5, index, chain, 0), sk_seed)
            for step in range(BONSAI_WOTS_STEPS):
                value = tree_hash(small, address(0, index, chain, step), value)
            ends.append(value)
        return tree_hash(large, address(1, index, 0, 0), *ends)

    def node(height, index):
        if height == 0:
            return leaf(index)
        left, right = node(height - 1, 2 * index), node(height - 1, 2 * index + 1)
        return tree_hash(small, address(2, 0, height, index), left, right)

    if mode == 1:
        return s + node(BONSAI_TOP_HEIGHT, 0)

    # A regular key derives the right siblings above height 9.
    root = node(BONSAI_REGULAR_HEIGHT, 0)
    for height in range(BONSAI_REGULAR_HEIGHT, BONSAI_TOP_HEIGHT):
        sibling = hashlib.blake2b(
            s + address(2, 0, height, 1), key=sk_prf, person=b"ZPQPRNv1"
        ).digest()[:20]
        root = tree_hash(small, address(2, 0, height + 1, 0), root, sibling)
    return s + root


def public_key(scheme, values):
    """Returns the public key generated from the input values, or None."""
    if scheme.startswith("ML-DSA-"):
        from dilithium_py import ml_dsa

        pk, _ = getattr(ml_dsa, scheme.replace("-", "_")).key_derive(values["seed"])
        return pk
    if scheme.startswith("ML-KEM-"):
        from kyber_py import ml_kem

        ek, _ = getattr(ml_kem, scheme.replace("-", "_")).key_derive(
            values["d"] + values["z"]
        )
        return ek
    if scheme.startswith("SLH-DSA-"):
        import slhdsa
        from slhdsa.lowlevel.addresses import Address
        from slhdsa.lowlevel.xmss import XMSS

        par = getattr(slhdsa, scheme[len("SLH-DSA-") :].lower().replace("-", "_"))
        pk_root = XMSS(par).node(
            values["SK.seed"], 0, par.h_m, values["PK.seed"], Address(par.d - 1, 0)
        )
        return values["PK.seed"] + pk_root
    if scheme.startswith("ZPQ-B2SB-160-"):
        mode = {"REGULAR": 0, "HIGH-VOLUME": 1}[scheme[len("ZPQ-B2SB-160-") :]]
        return bonsai_public_key(values["K"], values["S"], mode)
    return None


def vector(description, path, scheme):
    values = input_values(path, scheme)
    result = {
        "description": description,
        "path": path,
        "scheme": scheme,
        "input_values": {label: value.hex() for label, value in values.items()},
    }
    pk = public_key(scheme, values)
    if pk is not None:
        result["public_key_hash"] = hashlib.sha256(pk).hexdigest()
    return result


def vectors():
    # The example paths of the specification.
    yield vector(
        "Example: account-based chain",
        ["SLIP-9999", "60", "2", "ML-DSA-44"],
        "ML-DSA-44",
    )
    yield vector(
        "Example: UTXO-based chain",
        ["SLIP-9999", "0", "2", "p2mr", "SLH-DSA-SHAKE-128s", "1", "14"],
        "SLH-DSA-SHAKE-128s",
    )

    # Handling of paths.
    yield vector(
        "Scheme label directly below the application label",
        ["SLIP-9999", "ML-KEM-768", "0"],
        "ML-KEM-768",
    )
    yield vector(
        "No key pair labels",
        ["SLIP-9999", "0", "2", "p2mr", "1", "14", "ML-DSA-65"],
        "ML-DSA-65",
    )
    yield vector(
        "Integer labels 0 and 2147483648",
        ["SLIP-9999", "0", "ML-DSA-44", "2147483648"],
        "ML-DSA-44",
    )
    yield vector(
        "Context label and key pair label equal to an input label",
        ["SLIP-9999", "seed", "ML-DSA-44", "seed"],
        "ML-DSA-44",
    )

    # Every scheme in the registry.
    for scheme in SCHEMES:
        yield vector(scheme, ["SLIP-9999", "0", scheme], scheme)


if __name__ == "__main__":
    print(json.dumps(list(vectors()), indent=2))
