"""Modulo de criptografia"""
import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def generate_keypair():
    """Genera un par de claves (privada y pública) usando curvas elípticas (ECC) con el estándar SECP256R1"""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key

def serialize_public_key(public_key):
    """Convierte una clave pública a formato PEM"""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def deserialize_public_key(pem_data):
    """recibe datos en PEM y devuelve un objeto clave pública usable."""
    return serialization.load_pem_public_key(pem_data)

def derive_shared_key(private_key, peer_public_key):
    """Usa ECDH PARA desifrar el texto secreto
    luego lo convierte en una clave simétrica de 32 bytes (256 bits) con HKDF (función derivadora de clave con SHA-256)."""
    shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake data',
    ).derive(shared_key)

def encrypt_message(key, message):
    """Cifra mensaje usando AES CON GCM, usa un vector de inicializacion aleatorio de 12 bytes"""
    iv = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(message.encode()) + encryptor.finalize()
    return iv + encryptor.tag + ciphertext

def decrypt_message(key, data):
    """Hace lo inverso al anterior funcion, extrae IV, tag y ciphertex con AES-GCM"""
    iv = data[:12]
    tag = data[12:28]
    ciphertext = data[28:]
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return plaintext.decode()
