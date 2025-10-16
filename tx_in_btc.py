import struct
import binascii
import hashlib
import requests
import base58
import secrets
from pyasn1.type import univ
from pyasn1.codec.der import encoder

# Константы
modulo = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
x = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
start_point = [x, y]

def get_pubkey_from_adress(adress):
  return base58.b58decode(adress)[1:21]

# VARIABLES

# Private key of sender
private_key = 0x87f4a7b18d48c0bc4b921650bb69d7745130fbf484a52241f57f59e07759cabb
# HASH-160 publickey receive
send_to_adress = get_pubkey_from_adress(b"mkh3tXcJA6jXGGcoz6XYWyTR1xS1hM7hKJ")
# script for scriptPubKey
scriptPubKey = (binascii.a2b_hex("76a914") + send_to_adress + binascii.a2b_hex("88ac"))
# Info about prev output
# id tx + vout (number output) + scriptpubkey fro subscription tx
txid = binascii.a2b_hex("d4f7376a04034c8e32e884fecf5407253d2a05c9f7b52dfe1be75f98cd6e948e")[::-1]
vout = struct.pack("<i", 1)
prev_scriptpubkey = binascii.a2b_hex("76a914a5b53f5a866a11ecc7c648eae4a5895958bbcc8588ac")

# Eliptic curve function
def mod_inv(val):
  return pow(val, -1, modulo)
def mod_inv_n(val):
  return pow(val, -1, n)
def mod(val):
  return val % modulo
def mod_n(val):
  return val % n

def point_addition(first_point, second_point):
  lamda = (second_point[1] - first_point[1]) * mod_inv(second_point[0] - first_point[0])
  x_coord = mod(lamda ** 2 - first_point[0] - second_point[0])
  y_coord = mod(lamda * (first_point[0] - x_coord) - first_point[1])
  return [x_coord, y_coord]

def point_doubling(point):
  lamda = 3 * point[0] ** 2 * mod_inv(2 * point[1])
  x_coord = mod(lamda ** 2 - 2 * point[0])
  y_coord = mod(lamda * (point[0] - x_coord) - point[1])
  return [x_coord, y_coord]

def scalar_multiplication(scalar, point):
  points = [point]
  last_point = point
  current_scalar = 1
  while current_scalar * 2 <= scalar:
    current_scalar = current_scalar * 2
    last_point = point_doubling(last_point)
    points.append(last_point)

  if (current_scalar == scalar):
    return [last_point[0], last_point[1]]
  
  while current_scalar != scalar:
    for x in reversed(range(len(points))):
      if (current_scalar + 2 ** x <= scalar):
        last_point = point_addition(last_point, points[x])
        current_scalar = current_scalar + 2 ** x
        break
      else:
        continue

  return [last_point[0], last_point[1]]

# bitcoin function
def generate_public_key(x_coord, y_coord): 
  key = hex(x_coord)[2:]
  if (len(key) % 2 != 0):
    key = "0" + key
  if (y_coord % 2 == 0):
    return "02" + key
  return "03" + key

# DER encryption sign
def encode_signature_to_der(r, s):
    signature_seq = univ.Sequence()
    
    signature_seq.setComponentByPosition(0, univ.Integer(r))
    signature_seq.setComponentByPosition(1, univ.Integer(s))
    der_signature = encoder.encode(signature_seq)
    return der_signature

def compact_size(int):
  if (int < 255):
    return struct.pack("<i", int)[:1]
  return struct.pack("<i", int)[:2]

# Sign creation
def create_signature(hash):
  nonce = int(secrets.token_hex(32), 16)
  R = scalar_multiplication(nonce, start_point)
  r = mod_n(R[0])
  s = mod_n(mod_inv_n(nonce) * (int(hash, 16) + private_key * r))

  if s > n // 2:
      s = n - s
  return [r, s]

# Creation tx for signing
def create_tx_for_signing():
  version = struct.pack("<i", 2)
  input_count = compact_size(1)

  scrptsigsize_placholder = compact_size(len(prev_scriptpubkey))
  scriptPubKeySize = compact_size(len(scriptPubKey))
  sequence = binascii.a2b_hex("ffffffff")

  output_count = compact_size(1)

  amount = struct.pack("<q", 18000)

  locktime = struct.pack("<i", 0)
  sighash = struct.pack("<i", 1)

  return (version + input_count + txid + vout + scrptsigsize_placholder + prev_scriptpubkey + sequence + output_count + amount + scriptPubKeySize + scriptPubKey + locktime + sighash)

# Sign creation
def create_tx(scrptsig):
  version = struct.pack("<i", 2)
  input_count = compact_size(1)

  sequence = binascii.a2b_hex("ffffffff")
  scriptPubKeySize = compact_size(len(scriptPubKey))

  output_count = compact_size(1)

  amount = struct.pack("<q", 18000)

  locktime = struct.pack("<i", 0)

  return version + input_count + txid + vout + scrptsig + sequence + output_count + amount + scriptPubKeySize + scriptPubKey + locktime

public_key_sender = scalar_multiplication(private_key, start_point)
public_key_sender = binascii.a2b_hex(generate_public_key(public_key_sender[0], public_key_sender[1]))

# Signing empty tx
tx_for_signing = create_tx_for_signing()
tx_hash_first =  hashlib.sha256(tx_for_signing).digest()
tx_hash =  hashlib.sha256(tx_hash_first).hexdigest()
r, s = create_signature(tx_hash)

# DER encription tx
der_signature = (encode_signature_to_der(r, s) + compact_size(1))

# creating scriptsig from signature and publickey's sender
scriptsig = compact_size(len(der_signature)) + der_signature + compact_size(len(public_key_sender)) + public_key_sender
scriptsigsize = compact_size(len(scriptsig))
scriptsig = (scriptsigsize + scriptsig)

# raw transaction
raw_tx = create_tx(scriptsig)

# ID of made tx: 8bd4c7fefde9d51b861bcdc2f36a5bb055f06cab8bdf13332d18887164c58945

print("raw tx:", raw_tx.hex())
print("=================================")
x = requests.get("https://blockstream.info/testnet/api/tx/8bd4c7fefde9d51b861bcdc2f36a5bb055f06cab8bdf13332d18887164c58945")
print(x.text)
