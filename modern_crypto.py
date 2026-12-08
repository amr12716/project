import base64
from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

# --- AES (128-bit CBC) ---
def aes_encrypt(raw_bytes: bytes, key_str: str):
    key = key_str.encode('utf-8').ljust(16, b'\0')[:16]
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct_bytes = cipher.encrypt(pad(raw_bytes, AES.block_size))
    return base64.b64encode(iv + ct_bytes).decode('utf-8')

def aes_decrypt(b64_cipher: str, key_str: str):
    key = key_str.encode('utf-8').ljust(16, b'\0')[:16]
    raw = base64.b64decode(b64_cipher)
    iv, ct = raw[:16], raw[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size)

# --- DES (64-bit CBC) ---
def des_encrypt(raw_bytes: bytes, key_str: str):
    key = key_str.encode('utf-8').ljust(8, b'\0')[:8]
    iv = get_random_bytes(8)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    ct_bytes = cipher.encrypt(pad(raw_bytes, DES.block_size))
    return base64.b64encode(iv + ct_bytes).decode('utf-8')

def des_decrypt(b64_cipher: str, key_str: str):
    key = key_str.encode('utf-8').ljust(8, b'\0')[:8]
    raw = base64.b64decode(b64_cipher)
    iv, ct = raw[:8], raw[8:]
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), DES.block_size)

# --- RSA (Asymmetric Key Generation & Encryption) ---
def generate_rsa_keys():
    key = RSA.generate(2048)
    private_key = key.export_key().decode('utf-8')
    public_key = key.publickey().export_key().decode('utf-8')
    return public_key, private_key

def rsa_encrypt(message: str, public_key_pem: str):
    pub_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(pub_key)
    encrypted = cipher.encrypt(message.encode('utf-8'))
    return base64.b64encode(encrypted).decode('utf-8')

def rsa_decrypt(b64_cipher: str, private_key_pem: str):
    priv_key = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(priv_key)
    decrypted = cipher.decrypt(base64.b64decode(b64_cipher))
    return decrypted.decode('utf-8')