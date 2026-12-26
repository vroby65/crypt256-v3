"""Generate the v3 test vector independently using libsodium and hashlib."""
import ctypes as C
import ctypes.util
import hashlib
import hmac
import json
from pathlib import Path

lib = C.CDLL(ctypes.util.find_library("sodium"))
lib.sodium_init()
lib.crypto_pwhash.argtypes = [C.c_void_p, C.c_ulonglong, C.c_char_p,
    C.c_ulonglong, C.c_char_p, C.c_ulonglong, C.c_size_t, C.c_int]
lib.crypto_pwhash.restype = C.c_int
password = b"crypt256-test"
nonce = bytes(range(32))
plain = bytes(range(65))
master = C.create_string_buffer(32)
assert lib.crypto_pwhash(master, 32, password, len(password), nonce[:16],
                         3, 64*1024*1024, 2) == 0
def mac(key, msg):
    return hmac.digest(key, msg, "sha256")
state = mac(master.raw, b"Crypt256-v3:stream\0" + nonce)
auth = mac(master.raw, b"Crypt256-v3:auth\0" + nonce)
cipher = bytearray()
for i, b in enumerate(plain):
    if i % 16 == 0:
        state = hashlib.sha256(state).digest()
    cipher.append((b + state[i % 16]) % 256)
body = b"C256v3\r\n" + nonce + cipher
result = body + mac(auth, body)
Path(__file__).with_name("vector.json").write_text(json.dumps({
    "password_hex": password.hex(), "nonce_hex": nonce.hex(),
    "plaintext_hex": plain.hex(), "file_hex": result.hex(),
}, indent=2) + "\n")
