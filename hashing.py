import argparse
import hashlib
import secrets

parser = argparse.ArgumentParser()
parser.add_argument("password")
parser.add_argument("--salt", help="Salt hexadecimal; se omitido, gera um novo")
args = parser.parse_args()

salt = bytes.fromhex(args.salt) if args.salt else secrets.token_bytes(16)
password_hash = hashlib.pbkdf2_hmac(
    "sha256",
    args.password.encode("utf-8"),
    salt,
    600_000,
)

print("salt:", salt.hex())
print("password:", password_hash.hex())

