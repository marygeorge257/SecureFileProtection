"""
crypto_engine.py  -  Secure File Protection (core cryptographic engine)
======================================================================
Course : Principles of Cryptology  (Faculty of Computers and Information)

Two protection functions
------------------------
1) CONFIDENTIALITY
      original file --AES-256-CBC--> encrypted file
      AES file key   --RSA-OAEP----> protected key

2) INTEGRITY  (the required chain)
      original file -> SHA-256 -> DES -> AES -> RSA -> protected integrity info

The decryption side performs the reverse operations, recovers the file and
the original hash, hashes the recovered file again and compares both hashes.

Output format: a single JSON "package" (.sfp = Secure File Package) with all
binary fields Base64-encoded.  Nothing secret is stored in clear text.
"""
import base64
import hashlib
import json
import os
import time
import warnings

from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# --- DES: exposed through 3DES with K1=K2=K3, which is mathematically single DES.
try:  # cryptography >= 43
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # older versions
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

warnings.filterwarnings("ignore", category=Warning, module="cryptography")

PACKAGE_MAGIC = "SFP-1"
SUPPORTED_EXTENSIONS = (".txt", ".docx", ".pptx")
RSA_BITS = 2048
AES_KEY_LEN = 32      # AES-256
DES_KEY_LEN = 8       # 64 bit (56 effective)
AES_BLOCK = 16
DES_BLOCK = 8


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _oaep():
    return rsa_padding.OAEP(
        mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


# ----------------------------------------------------------------------------
# primitive layers (each one is a tiny, separately testable function)
# ----------------------------------------------------------------------------
def sha256_bytes(data: bytes) -> bytes:
    """Layer 0 - SHA-256 of raw bytes (works for TXT / DOCX / PPTX alike)."""
    return hashlib.sha256(data).digest()


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(padded) + enc.finalize()


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(data) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def des_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    padder = sym_padding.PKCS7(64).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(TripleDES(key * 3), modes.CBC(iv)).encryptor()  # K,K,K == DES
    return enc.update(padded) + enc.finalize()


def des_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    dec = Cipher(TripleDES(key * 3), modes.CBC(iv)).decryptor()
    padded = dec.update(data) + dec.finalize()
    unpadder = sym_padding.PKCS7(64).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def rsa_encrypt(public_key, data: bytes) -> bytes:
    return public_key.encrypt(data, _oaep())


def rsa_decrypt(private_key, data: bytes) -> bytes:
    return private_key.decrypt(data, _oaep())


def des_self_test() -> bool:
    """Check that TripleDES(K,K,K) really behaves as single DES, using the
    classic test vector (key 133457799BBCDFF1, plaintext 0123456789ABCDEF
    -> ciphertext 85E813540F0AB405)."""
    key = bytes.fromhex("133457799BBCDFF1")
    enc = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    out = enc.update(bytes.fromhex("0123456789ABCDEF")) + enc.finalize()
    return out == bytes.fromhex("85E813540F0AB405")


# ----------------------------------------------------------------------------
# RSA key management
# ----------------------------------------------------------------------------
def generate_rsa_keypair(key_dir="keys", password: str = "", bits: int = RSA_BITS):
    """Create RSA key pair and save as PEM. Private key is password-protected
    when a password is given."""
    os.makedirs(key_dir, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    enc = (serialization.BestAvailableEncryption(password.encode())
           if password else serialization.NoEncryption())
    priv_path = os.path.join(key_dir, "private_key.pem")
    pub_path = os.path.join(key_dir, "public_key.pem")
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, enc))
    with open(pub_path, "wb") as f:
        f.write(private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv_path, pub_path


def load_public_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_private_key(path, password: str = ""):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(), password=password.encode() if password else None)


# ----------------------------------------------------------------------------
# ENCRYPTION  (confidentiality + integrity protection)
# ----------------------------------------------------------------------------
def protect_file(input_path: str, public_key_path: str, output_path: str = None,
                 log=print):
    """Encrypt a file and build the protected integrity information.

    Returns (output_path, trace) where trace holds every intermediate value
    so it can be shown in the UI / presentation.
    """
    ext = os.path.splitext(input_path)[1].lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(f"Unsupported file type '{ext}'. "
                         f"Supported: {', '.join(SUPPORTED_EXTENSIONS)}")
    public_key = load_public_key(public_key_path)
    t0 = time.perf_counter()

    # 1) read as binary
    with open(input_path, "rb") as f:
        data = f.read()
    log(f"[1] Read file as binary: {len(data)} bytes")

    # ---------------- integrity chain ----------------
    # 2) SHA-256
    h = sha256_bytes(data)
    log(f"[2] SHA-256            : {h.hex()}")

    # 3) DES
    des_key, des_iv = os.urandom(DES_KEY_LEN), os.urandom(DES_BLOCK)
    l_des = des_cbc_encrypt(des_key, des_iv, h)
    log(f"[3] DES(SHA-256)       : {l_des.hex()}")

    # 4) AES
    int_key, int_iv = os.urandom(AES_KEY_LEN), os.urandom(AES_BLOCK)
    l_aes = aes_cbc_encrypt(int_key, int_iv, l_des)
    log(f"[4] AES(DES result)    : {l_aes.hex()}")

    # 5) RSA
    l_rsa = rsa_encrypt(public_key, l_aes)
    log(f"[5] RSA(AES result)    : {l_rsa.hex()[:64]}...  ({len(l_rsa)} bytes)")

    # RSA-protected keys needed to walk the chain backwards
    protected_integrity_keys = rsa_encrypt(public_key, des_key + int_key)

    # ---------------- file confidentiality ----------------
    file_key, file_iv = os.urandom(AES_KEY_LEN), os.urandom(AES_BLOCK)
    encrypted_file = aes_cbc_encrypt(file_key, file_iv, data)
    protected_file_key = rsa_encrypt(public_key, file_key)
    log(f"[6] AES-256 encrypted file: {len(encrypted_file)} bytes")
    log(f"[7] AES file key protected with RSA-OAEP ({len(protected_file_key)} bytes)")

    package = {
        "format": PACKAGE_MAGIC,
        "original_filename": os.path.basename(input_path),
        "original_size": len(data),
        "algorithms": {
            "file_encryption": "AES-256-CBC (PKCS7)",
            "key_protection": "RSA-2048 OAEP (SHA-256)",
            "integrity_chain": "SHA-256 -> DES-CBC -> AES-256-CBC -> RSA-2048 OAEP",
        },
        "confidentiality": {
            "iv": b64e(file_iv),
            "encrypted_file": b64e(encrypted_file),
            "protected_file_key": b64e(protected_file_key),
        },
        "integrity": {
            "des_iv": b64e(des_iv),
            "aes_iv": b64e(int_iv),
            "protected_integrity_keys": b64e(protected_integrity_keys),
            "protected_integrity_info": b64e(l_rsa),
        },
    }
    if output_path is None:
        os.makedirs("output", exist_ok=True)
        output_path = os.path.join("output", os.path.basename(input_path) + ".sfp")
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(package, f, indent=2)

    elapsed = time.perf_counter() - t0
    log(f"[8] Package saved: {output_path}  ({elapsed*1000:.1f} ms)")
    trace = {
        "file_size": len(data), "sha256": h.hex(), "des_result": l_des.hex(),
        "aes_result": l_aes.hex(), "rsa_result": l_rsa.hex(),
        "encrypted_file_size": len(encrypted_file),
        "package_size": os.path.getsize(output_path), "seconds": elapsed,
    }
    return output_path, trace


# ----------------------------------------------------------------------------
# DECRYPTION + VERIFICATION
# ----------------------------------------------------------------------------
def recover_file(package_path: str, private_key_path: str, password: str = "",
                 output_dir: str = "output", log=print):
    """Reverse everything, recover the file and verify its integrity.

    Returns (recovered_path or None, result dict). result["authentic"] is
    True/False.
    """
    t0 = time.perf_counter()
    with open(package_path, "r", encoding="utf-8") as f:
        pkg = json.load(f)
    if pkg.get("format") != PACKAGE_MAGIC:
        raise ValueError("Not a valid Secure File Package (.sfp)")
    private_key = load_private_key(private_key_path, password)

    conf, integ = pkg["confidentiality"], pkg["integrity"]

    # ---- integrity chain, reversed: RSA -> AES -> DES -> SHA-256 hash
    keys = rsa_decrypt(private_key, b64d(integ["protected_integrity_keys"]))
    des_key, int_key = keys[:DES_KEY_LEN], keys[DES_KEY_LEN:]
    l_aes = rsa_decrypt(private_key, b64d(integ["protected_integrity_info"]))
    log(f"[1] RSA decryption   -> {l_aes.hex()}")
    l_des = aes_cbc_decrypt(int_key, b64d(integ["aes_iv"]), l_aes)
    log(f"[2] AES decryption   -> {l_des.hex()}")
    original_hash = des_cbc_decrypt(des_key, b64d(integ["des_iv"]), l_des)
    log(f"[3] DES decryption   -> recovered SHA-256: {original_hash.hex()}")

    # ---- file confidentiality, reversed
    file_key = rsa_decrypt(private_key, b64d(conf["protected_file_key"]))
    log("[4] RSA decryption of the AES file key: OK")
    try:
        data = aes_cbc_decrypt(file_key, b64d(conf["iv"]),
                               b64d(conf["encrypted_file"]))
    except ValueError:
        log("[5] AES file decryption FAILED (ciphertext corrupted)")
        return None, {"authentic": False, "recovered_hash": None,
                      "original_hash": original_hash.hex(),
                      "reason": "Ciphertext corrupted - decryption failed"}
    log(f"[5] AES file decryption: {len(data)} bytes recovered")

    os.makedirs(output_dir, exist_ok=True)
    # basename: a modified package must not be able to write outside output_dir
    safe_name = os.path.basename(str(pkg["original_filename"]).replace("\\", "/"))
    out_path = os.path.join(output_dir, "recovered_" + (safe_name or "file"))
    with open(out_path, "wb") as f:
        f.write(data)

    # ---- verification
    new_hash = sha256_bytes(data)
    log(f"[6] SHA-256 of recovered file: {new_hash.hex()}")
    authentic = new_hash == original_hash
    log("[7] Compare hashes: " + ("MATCH -> file is AUTHENTIC, integrity kept"
                                  if authentic else
                                  "NOT MATCH -> file was MODIFIED"))
    result = {
        "authentic": authentic, "original_hash": original_hash.hex(),
        "recovered_hash": new_hash.hex(), "recovered_size": len(data),
        "seconds": time.perf_counter() - t0, "reason": "",
    }
    return out_path, result


# ----------------------------------------------------------------------------
# helper used by the demo / tests to simulate an attacker
# ----------------------------------------------------------------------------
def tamper_package(package_path: str, out_path: str):
    """Flip one byte inside the encrypted file (simulates modification)."""
    with open(package_path, "r", encoding="utf-8") as f:
        pkg = json.load(f)
    ct = bytearray(b64d(pkg["confidentiality"]["encrypted_file"]))
    ct[0] ^= 0x01          # CBC: block 0 becomes garbage, one bit flips in block 1
    pkg["confidentiality"]["encrypted_file"] = b64e(bytes(ct))
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(pkg, f, indent=2)
    return out_path
