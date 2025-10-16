# Manual Bitcoin Transaction Creation (Educational Example)

**Brief**
This script manually builds and signs a simple Bitcoin transaction for testnet — from secp256k1 math to raw-tx serialization. Intended for learning only.

**Requirements**
Python 3.8+
pip install requests pyasn1 base58

**What it does**

- Implements basic secp256k1 operations (point addition, doubling, scalar multiplication).
- Derives a compressed public key from a private key.
- Manually assembles a transaction (one input, one output) and serializes fields.
- Creates the signing hash (SIGHASH_ALL), produces an ECDSA signature (DER) and inserts the scriptsig.
- Prints the raw tx (hex) and demonstrates a GET request to Blockstream API for the example txid.

**Limitations & warnings**

- Nonce is random; prefer RFC6979 or vetted libraries (ecdsa,
  coincurve).
- Only supports a single input and output; VarInt (compact_size) is
  simplified.
- Do not use with real funds.

**Quick start**

1.  Install dependencies.
2.  Replace test values (private_key, txid, vout, recipient address,
    amount).
3.  Run: python script — raw tx hex will be printed.

Or just check [here](https://blockstream.info/testnet/api/tx/8bd4c7fefde9d51b861bcdc2f36a5bb055f06cab8bdf13332d18887164c58945) :)
