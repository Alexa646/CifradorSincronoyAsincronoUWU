"""
Formato del paquete seguro (.scomm) y su construcción en el lado emisor.

El emisor elige el modo de cifrado según el tamaño del contenido:

  ASIMÉTRICO  (contenido <= capacidad de RSA-OAEP, 318 bytes con RSA-3072)
      El mensaje se cifra DIRECTAMENTE con RSA usando la llave pública.
      No existe password.

  HÍBRIDO     (contenido > capacidad de RSA)
      RSA no puede cifrar bloques grandes, así que el mensaje se cifra SOLO
      con Camellia (simétrico). RSA únicamente cifra el password de Camellia
      (43 bytes), que es lo que permite al receptor descifrarlo.

Campos del paquete (versión 2):
  version, modo ("asimetrico"|"hibrido"), tipo ("texto"|"archivo"),
  nombre_archivo, fecha, emisor{host,mac}, algoritmos
  mensaje_cifrado        asimétrico: base64( RSA-OAEP(mensaje) )
                         híbrido:    base64( sal || IV || Camellia-256-CBC(mensaje) )
  password_cifrado       asimétrico: null
                         híbrido:    base64( RSA-OAEP(password) )
  hash_sha384_original   SHA-384 del mensaje en claro
  hash_sha512_cifrado    SHA-512 de los bytes de mensaje_cifrado
  hash_blake2            BLAKE2b del bloque cifrado con RSA
                         (híbrido: el password cifrado; asimétrico: el mensaje cifrado)
"""
from __future__ import annotations

import base64
import json
import socket
from dataclasses import dataclass
from pathlib import Path

from . import cripto
from .util import ahora

VERSION = 2
EXTENSION = ".scomm"
MODO_ASIMETRICO = "asimetrico"
MODO_HIBRIDO = "hibrido"
MODOS = (MODO_ASIMETRICO, MODO_HIBRIDO)

_RSA = f"RSA-{cripto.RSA_BITS}-OAEP-SHA256"
ALGORITMOS = {
    MODO_ASIMETRICO: {
        "hash_original": "SHA-384",
        "cifrado_mensaje": _RSA,
        "hash_cifrado": "SHA-512",
        "hash_bloque_rsa": "BLAKE2b-512",
    },
    MODO_HIBRIDO: {
        "hash_original": "SHA-384",
        "cifrado_mensaje": f"Camellia-256-CBC/PKCS7, llave PBKDF2-HMAC-SHA256 x{cripto.PBKDF2_ITERACIONES}",
        "cifrado_password": _RSA,
        "hash_cifrado": "SHA-512",
        "hash_bloque_rsa": "BLAKE2b-512",
    },
}


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


def elegir_modo(tam_contenido: int, llave_publica, forzar: str = "auto") -> str:
    """
    Decide el modo de cifrado. En "auto": asimétrico si el contenido cabe en
    un bloque RSA-OAEP; híbrido (solo Camellia para el mensaje) si no cabe.
    """
    capacidad = cripto.capacidad_rsa(llave_publica)
    if forzar == MODO_ASIMETRICO and tam_contenido > capacidad:
        raise ValueError(f"El contenido ({tam_contenido} bytes) excede la capacidad de RSA "
                         f"({capacidad} bytes); no puede cifrarse en modo asimétrico.")
    if forzar in MODOS:
        return forzar
    return MODO_ASIMETRICO if tam_contenido <= capacidad else MODO_HIBRIDO


@dataclass
class ResultadoEmision:
    paquete: dict
    modo: str
    hash_sha384: str
    hash_sha512: str
    hash_blake2: str
    bytes_original: int
    bytes_cifrado: int


def construir_paquete(contenido: bytes, llave_publica, tipo: str,
                      nombre_archivo: str | None, mac_emisor: str,
                      modo: str = "auto") -> ResultadoEmision:
    modo = elegir_modo(len(contenido), llave_publica, modo)

    # Paso 3: hash SHA-384 del mensaje original
    h384 = cripto.sha384(contenido)

    # Paso 4: cifrado
    if modo == MODO_ASIMETRICO:
        # Mensaje corto: RSA directo con la llave pública recibida
        mensaje_cifrado = cripto.cifrar_rsa(llave_publica, contenido)
        password_cifrado = None
        bloque_rsa = mensaje_cifrado
    else:
        # Mensaje largo: solo Camellia para el mensaje; RSA protege el password
        password = cripto.generar_password()
        mensaje_cifrado = cripto.cifrar_camellia(contenido, password)
        password_cifrado = cripto.cifrar_rsa(llave_publica, password)
        del password  # el password en claro no sale de esta función
        bloque_rsa = password_cifrado

    # Paso 5: hash SHA-512 del mensaje ya cifrado
    h512 = cripto.sha512(mensaje_cifrado)

    # Paso 6: hash BLAKE2 de lo cifrado con RSA (el password cifrado en modo híbrido)
    hb2 = cripto.blake2(bloque_rsa)

    paquete = {
        "version": VERSION,
        "modo": modo,
        "tipo": tipo,
        "nombre_archivo": nombre_archivo,
        "fecha": ahora(),
        "emisor": {"host": socket.gethostname(), "mac": mac_emisor},
        "algoritmos": ALGORITMOS[modo],
        "mensaje_cifrado": b64e(mensaje_cifrado),
        "password_cifrado": b64e(password_cifrado) if password_cifrado else None,
        "hash_sha384_original": h384,
        "hash_sha512_cifrado": h512,
        "hash_blake2": hb2,
    }
    return ResultadoEmision(paquete, modo, h384, h512, hb2, len(contenido), len(mensaje_cifrado))


def guardar_paquete(paquete: dict, ruta: Path) -> Path:
    ruta = Path(ruta)
    if ruta.suffix != EXTENSION:
        ruta = ruta.with_suffix(EXTENSION)
    ruta.write_text(json.dumps(paquete, indent=2), encoding="utf-8")
    return ruta


def cargar_paquete(ruta: Path) -> dict:
    return json.loads(Path(ruta).read_text(encoding="utf-8"))


# ------------------------------------------------- simulación de ataques
def _voltear_bit(campo_b64: str, posicion: int) -> str:
    b = bytearray(b64d(campo_b64))
    b[posicion] ^= 0x01
    return b64e(bytes(b))


def simular_ataque(paquete: dict, objetivo: str) -> dict:
    """
    Altera el paquete en tránsito para demostrar cada validación del receptor.
      blake2 -> se altera un bit del bloque cifrado con RSA
                (password cifrado en híbrido; mensaje cifrado en asimétrico)
      sha512 -> se altera un bit del mensaje cifrado. En modo asimétrico el
                atacante además recalcula BLAKE2 para pasar el paso 9, y es
                el paso 11 (SHA-512) el que lo detecta.
      sha384 -> se sustituye el hash del original (contenido suplantado)
    """
    p = dict(paquete)
    asimetrico = p.get("modo") == MODO_ASIMETRICO
    if objetivo == "blake2":
        campo = "mensaje_cifrado" if asimetrico else "password_cifrado"
        p[campo] = _voltear_bit(p[campo], len(b64d(p[campo])) // 2)
    elif objetivo == "sha512":
        p["mensaje_cifrado"] = _voltear_bit(p["mensaje_cifrado"], -1)
        if asimetrico:
            p["hash_blake2"] = cripto.blake2(b64d(p["mensaje_cifrado"]))
    elif objetivo == "sha384":
        p["hash_sha384_original"] = cripto.sha384(b"contenido suplantado por un atacante")
    else:
        raise ValueError(f"Objetivo de ataque desconocido: {objetivo}")
    return p
