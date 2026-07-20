import base64
import hashlib
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from config import Config

def _get_aes_key() -> bytes:
    """Derive a fixed 32-byte AES key from application configuration."""
    raw_key = Config.AES_SECRET_KEY.encode('utf-8')
    return hashlib.sha256(raw_key).digest()

def encrypt_data(plaintext: str) -> str:
    """
    Encrypts plaintext using AES-256-CBC mode with random Initialization Vector (IV).
    Returns a URL-safe Base64 encoded string containing IV + Ciphertext.
    """
    if not plaintext:
        return ""
    
    key = _get_aes_key()
    iv = os.urandom(16)
    
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext.encode('utf-8')) + padder.finalize()
    
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    
    combined = iv + ciphertext
    return base64.b64encode(combined).decode('utf-8')

def decrypt_data(ciphertext_b64: str) -> str:
    """
    Decrypts Base64 encoded ciphertext encrypted with encrypt_data.
    Returns original decrypted UTF-8 plaintext.
    """
    if not ciphertext_b64:
        return ""
    
    try:
        combined = base64.b64decode(ciphertext_b64.encode('utf-8'))
        if len(combined) < 17:
            return "[Decryption Error: Invalid Ciphertext]"
        
        iv = combined[:16]
        ciphertext = combined[16:]
        
        key = _get_aes_key()
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        
        unpadder = padding.PKCS7(128).unpadder()
        unpadded_data = unpadder.update(padded_data) + unpadder.finalize()
        
        return unpadded_data.decode('utf-8')
    except Exception:
        return "[Decryption Error: Data Tampered or Key Mismatch]"

def hash_sha256(text: str) -> str:
    """Computes SHA-256 hash for exact-match indexing of encrypted fields."""
    if not text:
        return ""
    return hashlib.sha256(text.strip().lower().encode('utf-8')).hexdigest()
