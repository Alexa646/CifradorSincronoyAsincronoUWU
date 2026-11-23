"""
Núcleo criptográfico del sistema SecureComm.

Algoritmos usados (según la especificación):
  - SHA-384   -> hash del mensaje original (integridad extremo a extremo)
  - Camellia  -> cifrado simétrico del mensaje (Camellia-256-CBC + PKCS7)
  - RSA-OAEP  -> cifrado del password con la llave pública del receptor
  - SHA-512   -> hash del mensaje ya cifrado
  - BLAKE2b   -> hash del password cifrado

El "password" es un secreto aleatorio de alta entropía generado por cada envío.
La llave de Camellia se deriva del password con PBKDF2-HMAC-SHA256 y una sal
aleatoria, de modo que nunca se reutiliza la misma llave entre mensajes.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as apadding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

RSA_BITS = 3072
CAMELLIA_KEY_BYTES = 32          # Camellia-256
BLOQUE_BYTES = 16                # tamaño de bloque de Camellia (128 bits)
SAL_BYTES = 16
PBKDF2_ITERACIONES = 310_000


# ----------------------------------------------------------------- hashes
def sha384(datos: bytes) -> str:
    return hashlib.sha384(datos).hexdigest()


def sha512(datos: bytes) -> str:
    return hashlib.sha512(datos).hexdigest()


def blake2(datos: bytes) -> str:
    return hashlib.blake2b(datos).hexdigest()


def hashes_iguales(a: str, b: str) -> bool:
    """Comparación en tiempo constante (evita ataques de temporización)."""
    return hmac.compare_digest(a.encode(), b.encode())


# ------------------------------------------------------- cifrado simétrico
def generar_password() -> bytes:
    """Password aleatorio de 256 bits de entropía (43 caracteres base64url)."""
    return secrets.token_urlsafe(32).encode()


def _derivar_llave(password: bytes, sal: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=CAMELLIA_KEY_BYTES,
        salt=sal,
        iterations=PBKDF2_ITERACIONES,
    )
    return kdf.derive(password)


def cifrar_camellia(datos: bytes, password: bytes) -> bytes:
    """Devuelve el mensaje cifrado como un solo bloque: sal || IV || texto_cifrado."""
    sal = os.urandom(SAL_BYTES)
    iv = os.urandom(BLOQUE_BYTES)
    llave = _derivar_llave(password, sal)

    relleno = padding.PKCS7(BLOQUE_BYTES * 8).padder()
    datos_rellenos = relleno.update(datos) + relleno.finalize()

    cifrador = Cipher(algorithms.Camellia(llave), modes.CBC(iv)).encryptor()
    return sal + iv + cifrador.update(datos_rellenos) + cifrador.finalize()


def descifrar_camellia(blob: bytes, password: bytes) -> bytes:
    if len(blob) < SAL_BYTES + 2 * BLOQUE_BYTES:
        raise ValueError("Mensaje cifrado demasiado corto")
    sal = blob[:SAL_BYTES]
    iv = blob[SAL_BYTES:SAL_BYTES + BLOQUE_BYTES]
    cuerpo = blob[SAL_BYTES + BLOQUE_BYTES:]
    llave = _derivar_llave(password, sal)

    descifrador = Cipher(algorithms.Camellia(llave), modes.CBC(iv)).decryptor()
    datos_rellenos = descifrador.update(cuerpo) + descifrador.finalize()

    quitar = padding.PKCS7(BLOQUE_BYTES * 8).unpadder()
    return quitar.update(datos_rellenos) + quitar.finalize()


# ------------------------------------------------------ cifrado asimétrico
_OAEP = apadding.OAEP(
    mgf=apadding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def generar_par_rsa() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)


def cifrar_rsa(llave_publica, datos: bytes) -> bytes:
    return llave_publica.encrypt(datos, _OAEP)


def descifrar_rsa(llave_privada, datos: bytes) -> bytes:
    return llave_privada.decrypt(datos, _OAEP)


def publica_a_pem(llave_publica) -> bytes:
    return llave_publica.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def pem_a_publica(pem: bytes):
    llave = serialization.load_pem_public_key(pem)
    if not isinstance(llave, rsa.RSAPublicKey):
        raise ValueError("La llave recibida no es RSA")
    if llave.key_size < 2048:
        raise ValueError(f"Llave RSA demasiado débil ({llave.key_size} bits)")
    return llave


def privada_a_pem_protegida(llave_privada, frase: bytes) -> bytes:
    """Serializa la llave privada cifrada con la frase de paso (PKCS#8 + AES-256)."""
    return llave_privada.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(frase),
    )


def pem_a_privada(pem: bytes, frase: bytes):
    return serialization.load_pem_private_key(pem, password=frase)


def huella(pem_publica: bytes) -> str:
    """Huella SHA-256 de la llave pública, para verificarla por otro canal."""
    h = hashlib.sha256(pem_publica).hexdigest().upper()
    return ":".join(h[i:i + 4] for i in range(0, 32, 4))


def capacidad_rsa(llave_publica) -> int:
    """
    Máximo de bytes que RSA-OAEP puede cifrar directamente con esta llave:
    k - 2·hLen - 2, con k = tamaño del módulo en bytes y hLen = 32 (SHA-256).
    Para RSA-3072 son 384 - 64 - 2 = 318 bytes.
    """
    return llave_publica.key_size // 8 - 2 * hashes.SHA256.digest_size - 2
