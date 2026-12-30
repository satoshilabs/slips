# Starknet-SLH-BLAKE2s-128f

The exact ASCII scheme label for [SLIP 27](../slip-0027.md) is `Starknet-SLH-BLAKE2s-128f`.
It identifies the [Starknet L1 variant](https://github.com/starkware-libs/starknet-l1/blob/00d34a771fc2245343b2ee2903120ab91aa810ac/crates/ledger_core/src/slh_blake2s.rs).
[FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) defines the underlying SLH algorithms and 128f parameters.
The BLAKE2s instantiation below is specific to Starknet. Its nominal 128-bit strength is a design target.

Use the FIPS 205 internal algorithms with the address serialization and hash functions defined below.
The parameters are `n = 16`, `h = 66`, `d = 22`, `h' = 3`, `a = 6`, `k = 33`, `lg w = 4` and `m = 34`.
The application defines the message supplied to the internal signing and verification algorithms.

## Key generation

Derive three sibling inputs under the chosen SLIP 27 path. For each of
`SK.seed`, `SK.prf` and `PK.seed`, use the first 16 bytes of the SLIP 21 key
of the child bearing that exact label. Pass them in that order to
`slh_keygen_internal` (FIPS 205, Algorithm 18).

Compute `PK.root` as the root of the height-3 XMSS tree at layer 21, tree 0.
The public key is `PK.seed || PK.root`. The secret key is
`SK.seed || SK.prf || PK.seed || PK.root`. Here `||` denotes byte concatenation.
A public key comparison alone does not check `SK.prf`, which is used during signing.

## Address encoding

Keep the address types and field assignments from FIPS 205, Section 4.2.
Serialize each address as 20 bytes in the following order. All fields are
unsigned little-endian integers. Set unused fields to zero.

| Offset in bytes | Length in bytes | Field |
| --- | --- | --- |
| 0 | 2 | Layer |
| 2 | 2 | Type |
| 4 | 8 | Tree |
| 12 | 2 | Key pair |
| 14 | 2 | Chain address or tree height |
| 16 | 4 | Hash address or tree index |

## Hash functions

Define `B(tag, X) = BLAKE2s-256(0x08000000 || tag || X)` using unkeyed
[BLAKE2s](https://www.rfc-editor.org/rfc/rfc7693) with a 32-byte digest.
The first four bytes are `08 00 00 00`, the little-endian length of the
eight ASCII tag bytes. Tags have no terminator. `first(n, X)` takes the
first n bytes of X after hashing where applicable.

For each row, return `first(16, B(tag, X))`. ADRS is the encoding above.

| Function | Tag | X |
| --- | --- | --- |
| PRF | `SLH-P/v0` | `PK.seed || ADRS || SK.seed` |
| F | `SLH-F/v0` | `PK.seed || ADRS || M1` |
| H | `SLH-H/v0` | `PK.seed || ADRS || left || right` |
| T_l | `SLH-T/v0` | `PK.seed || ADRS || M1 || ... || Ml` |
| PRF_msg | `SLH-R/v0` | `SK.prf || opt_rand || M` |

Each node, seed, `SK.prf`, randomizer R and `opt_rand` is 16 bytes.
M is the complete message passed to the internal algorithm.
Compute the 34-byte message digest using two expansion blocks.
`BE32(i)` encodes i as four **big-endian** bytes.

```text
D        = B("SLH-D/v0", R || PK.seed || PK.root || M)
block(i) = B("SLH-M/v0", R || PK.seed || D || BE32(i))
H_msg    = first(34, block(0) || block(1))
```

## Key generation test vector

Use the [SLIP 27 test master secret](testvectors.py) and path
`m / "SLIP-9999" / "0" / "Starknet-SLH-BLAKE2s-128f"`.
All values are hexadecimal. The [registry vectors](vectors.json) include
the three inputs and the SHA-256 digest of the serialized public key.

```text
SK.seed        = 78019ad1081a1cf5ffb1fcbdea2e77ba
SK.prf         = 76fd86f5f9406d20e4c134100e8d8df3
PK.seed        = 1a9703004b9c9a423d2cfc72de6d656d
PK.root        = 628a58d3b96679438915da096d82d1e9
SHA-256(PK)    = ca4e4ea57289b09ea181d45f687b48c503eb6c36177c18d7764203d8657b267d
```
