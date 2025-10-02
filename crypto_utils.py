import os
import json
import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from argon2 import PasswordHasher

# =========================
# RSA: gerar par de chaves
# =========================
def generate_rsa_keypair(bits=3072):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=bits,
        backend=default_backend()
    )
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return priv_pem, pub_pem

# =========================
# Criptografia híbrida RSA + AES
# =========================
def hybrid_encrypt(public_pem, plaintext: bytes) -> str:
    public_key = serialization.load_pem_public_key(public_pem, backend=default_backend())
    
    # Gera chave AES aleatória
    aes_key = os.urandom(32)  # AES-256
    iv = os.urandom(16)

    # Criptografa a mensagem com AES
    cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()

    # Criptografa a chave AES com RSA
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Retorna JSON codificado em base64
    payload = {
        "ekey": base64.b64encode(encrypted_key).decode(),
        "iv": base64.b64encode(iv).decode(),
        "data": base64.b64encode(ciphertext).decode(),
    }
    return json.dumps(payload)

def hybrid_decrypt(private_pem, payload: str) -> bytes:
    private_key = serialization.load_pem_private_key(private_pem, password=None, backend=default_backend())
    payload = json.loads(payload)

    encrypted_key = base64.b64decode(payload["ekey"])
    iv = base64.b64decode(payload["iv"])
    ciphertext = base64.b64decode(payload["data"])

    # Decripta chave AES com RSA
    aes_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Decripta mensagem
    cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return plaintext

# =========================
# Hash de senha com Argon2id
# =========================
ph = PasswordHasher()

def hash_password(password: str) -> str:
    return ph.hash(password)

def verify_password(hashed: str, password: str) -> bool:
    try:
        return ph.verify(hashed, password)
    except Exception:
        return False
