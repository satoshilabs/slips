#!/usr/bin/env python3
"""Generates the test vectors for SLIP 40.

The SLIP 39 mnemonics are taken from the test vectors of SLIP 39.
Requires the packages shamir-mnemonic and mnemonic.
"""

import hashlib
import hmac
import json
from typing import Dict, List, Tuple

from mnemonic import Mnemonic
from shamir_mnemonic import shamir
from shamir_mnemonic.share import Share

LANGUAGE_ENGLISH = 0

IDENTIFIER_LENGTH = 16
IDENTIFIER_INDEX = 253
LABEL_GROUP = b"SLIP-0040 group identifier"
LABEL_GROUP_SET = b"SLIP-0040 group set identifier"
SEED_IDENTIFIER_PATH = [b"SLIP-0021", b"Wallet identifier"]

SLIP39_VECTORS = [
    (
        "SLIP 39 share without sharing (128 bits)",
        [
            "duckling enlarge academic academic agency result length solution fridge kidney coal piece deal husband erode duke ajar critical decision keyboard",
        ],
    ),
    (
        "SLIP 39 shares, single group 2-of-3 (128 bits)",
        [
            "shadow pistol academic always adequate wildlife fancy gross oasis cylinder mustang wrist rescue view short owner flip making coding armed",
            "shadow pistol academic acid actress prayer class unknown daughter sweater depict flip twice unkind craft early superior advocate guest smoking",
        ],
    ),
    (
        "SLIP 39 shares, group threshold 2 (128 bits)",
        [
            "eraser senior decision roster beard treat identify grumpy salt index fake aviation theater cubic bike cause research dragon emphasis counter",
            "eraser senior ceramic snake clay various huge numb argue hesitate auction category timber browser greatest hanger petition script leaf pickup",
            "eraser senior ceramic shaft dynamic become junior wrist silver peasant force math alto coal amazing segment yelp velvet image paces",
            "eraser senior ceramic round column hawk trust auction smug shame alive greatest sheriff living perfect corner chest sled fumes adequate",
            "eraser senior decision smug corner ruin rescue cubic angel tackle skin skunk program roster trash rumor slush angel flea amazing",
        ],
    ),
    (
        "SLIP 39 share without sharing (256 bits)",
        [
            "theory painting academic academic armed sweater year military elder discuss acne wildlife boring employer fused large satoshi bundle carbon diagnose anatomy hamster leaves tracks paces beyond phantom capital marvel lips brave detect luck",
        ],
    ),
    (
        "Extendable SLIP 39 shares, single group 2-of-3 (128 bits)",
        [
            "enemy favorite academic acid cowboy phrase havoc level response walnut budget painting inside trash adjust froth kitchen learn tidy punish",
            "enemy favorite academic always academic sniff script carpet romp kind promise scatter center unfair training emphasis evening belong fake enforce",
        ],
    ),
]

BIP39_VECTORS = [
    ("BIP 39 mnemonic (12 words)", "all all all all all all all all all all all all"),
    (
        "BIP 39 mnemonic (24 words)",
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
    ),
]


def slip21_key(seed: bytes, path: List[bytes]) -> bytes:
    node = hmac.new(b"Symmetric key seed", seed, hashlib.sha512).digest()
    for label in path:
        node = hmac.new(node[:32], b"\x00" + label, hashlib.sha512).digest()
    return node[32:]


def seed_identifier(seed: bytes) -> bytes:
    return slip21_key(seed, SEED_IDENTIFIER_PATH)[:IDENTIFIER_LENGTH]


def polynomial_identifier(points: Dict[int, bytes], threshold: int, label: bytes) -> bytes:
    """Identifier of the polynomial through `points`, which map x-coordinates to values."""
    if threshold == 1:
        key = next(iter(points.values()))
    else:
        raw = [shamir.RawShare(x, value) for x, value in points.items()][:threshold]
        key = shamir._interpolate(raw, IDENTIFIER_INDEX)
    return hmac.new(key, label, hashlib.sha256).digest()[:IDENTIFIER_LENGTH]


def encode_share(share: Share) -> Tuple[bytes, bytes]:
    """Returns the public part and the private part of the encoding."""
    header = (
        (share.identifier << 25)
        | (int(share.extendable) << 24)
        | (share.iteration_exponent << 20)
        | (share.group_index << 16)
        | ((share.group_threshold - 1) << 12)
        | ((share.group_count - 1) << 8)
        | (share.index << 4)
        | (share.member_threshold - 1)
    )
    return header.to_bytes(5, "big"), share.value


def slip39_vector(description: str, mnemonics: List[str]) -> dict:
    shares = [Share.from_mnemonic(m) for m in mnemonics]
    group_threshold = shares[0].group_threshold

    groups: Dict[int, Dict[int, bytes]] = {}
    for share in shares:
        groups.setdefault(share.group_index, {})[share.index] = share.value

    group_identifiers = {}
    group_shares = {}
    for group_index, members in sorted(groups.items()):
        member_threshold = next(
            s.member_threshold for s in shares if s.group_index == group_index
        )
        if len(members) < member_threshold:
            continue
        group_identifiers[group_index] = polynomial_identifier(
            members, member_threshold, LABEL_GROUP
        )
        raw = [shamir.RawShare(x, value) for x, value in members.items()]
        group_shares[group_index] = shamir._recover_secret(member_threshold, raw)

    assert len(group_shares) >= group_threshold
    group_set_identifier = polynomial_identifier(
        group_shares, group_threshold, LABEL_GROUP_SET
    )

    seed = shamir.combine_mnemonics(mnemonics, b"")

    return {
        "description": description,
        "shares": [
            {
                "mnemonic": mnemonic,
                "public_part": encode_share(share)[0].hex(),
                "private_part": encode_share(share)[1].hex(),
                "group_identifier": group_identifiers[share.group_index].hex(),
            }
            for mnemonic, share in zip(mnemonics, shares)
        ],
        "group_set_identifier": group_set_identifier.hex(),
        "seed_identifier": seed_identifier(seed).hex(),
    }


def bip39_vector(description: str, mnemonic: str) -> dict:
    entropy = bytes(Mnemonic("english").to_entropy(mnemonic))
    seed = Mnemonic.to_seed(mnemonic, "")
    return {
        "description": description,
        "mnemonic": mnemonic,
        "public_part": bytes([LANGUAGE_ENGLISH]).hex(),
        "private_part": entropy.hex(),
        "seed_identifier": seed_identifier(seed).hex(),
    }


def main() -> None:
    vectors = [bip39_vector(*v) for v in BIP39_VECTORS]
    vectors += [slip39_vector(*v) for v in SLIP39_VECTORS]
    with open("vectors.json", "w") as f:
        json.dump(vectors, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
