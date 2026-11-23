"""
Lógica del receptor: gestión del par de llaves RSA y validación/extracción
de los paquetes recibidos (pasos 9 a 13 de la especificación).
"""
from __future__ import annotations

import getpass
import os
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidKey

from . import cripto
from .paquete import MODO_ASIMETRICO, MODO_HIBRIDO, MODOS, b64d, cargar_paquete
from .util import (Bitacora, alerta, borrado_seguro, info, nombre_seguro, ok, paso,
                   preparar_directorio_privado, resaltar)

ENV_FRASE = "SCOMM_FRASE"   # sólo para automatización/pruebas; en uso normal se pide por teclado


# ============================================================ llaves
class AlmacenLlaves:
    def __init__(self, base: Path):
        self.dir = preparar_directorio_privado(Path(base) / "llaves")
        self.ruta_privada = self.dir / "receptor_privada.pem"
        self.ruta_publica = self.dir / "receptor_publica.pem"

    def existe(self) -> bool:
        return self.ruta_privada.exists() and self.ruta_publica.exists()

    @staticmethod
    def _pedir_frase(confirmar: bool) -> bytes:
        if os.environ.get(ENV_FRASE):
            return os.environ[ENV_FRASE].encode()
        while True:
            f1 = getpass.getpass("Frase de paso de la llave privada: ")
            if not confirmar:
                return f1.encode()
            if len(f1) < 10:
                print("  La frase debe tener al menos 10 caracteres.")
                continue
            if f1 != getpass.getpass("Confirme la frase de paso: "):
                print("  Las frases no coinciden.")
                continue
            return f1.encode()

    def generar(self) -> None:
        info(f"Generando par RSA-{cripto.RSA_BITS} (puede tardar unos segundos)...")
        frase = self._pedir_frase(confirmar=True)
        privada = cripto.generar_par_rsa()
        pem_priv = cripto.privada_a_pem_protegida(privada, frase)
        # Se crea con permisos 0600 desde el inicio (sin ventana de exposición)
        fd = os.open(self.ruta_privada, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem_priv)
        self.ruta_publica.write_bytes(cripto.publica_a_pem(privada.public_key()))
        ok(f"Llave privada (cifrada con la frase) -> {self.ruta_privada}")
        ok(f"Llave pública -> {self.ruta_publica}")
        ok(f"Huella: {self.huella()}")

    def cargar_privada(self):
        frase = self._pedir_frase(confirmar=False)
        try:
            return cripto.pem_a_privada(self.ruta_privada.read_bytes(), frase)
        except (ValueError, TypeError, InvalidKey) as e:
            raise SystemExit("Frase de paso incorrecta o llave privada dañada.") from e

    def pem_publica(self) -> bytes:
        return self.ruta_publica.read_bytes()

    def huella(self) -> str:
        return cripto.huella(self.pem_publica())


# ============================================================ validación
@dataclass
class ResultadoRecepcion:
    estado: str                 # LISTO | ALTERADO | ERROR_SHA512 | VULNERADO | INVALIDO
    detalle: str
    ruta_salida: Path | None = None
    texto: str | None = None

    @property
    def exito(self) -> bool:
        return self.estado == "LISTO"


def _destino_unico(directorio: Path, nombre: str) -> Path:
    destino = directorio / nombre
    base, ext, n = destino.stem, destino.suffix, 1
    while destino.exists():
        destino = directorio / f"{base}_{n}{ext}"
        n += 1
    return destino


def procesar_paquete(ruta: Path, llave_privada, base_salida: Path,
                     bitacora: Bitacora) -> ResultadoRecepcion:
    ruta = Path(ruta)
    salida = preparar_directorio_privado(Path(base_salida))

    def descartar(estado: str, motivo: str) -> ResultadoRecepcion:
        borrado_seguro(ruta)
        alerta(motivo)
        alerta(f"El mensaje recibido fue ELIMINADO de forma segura ({ruta.name}).")
        bitacora.registrar("RECHAZADO", estado=estado, archivo=ruta.name, motivo=motivo.replace(" ", "_"))
        return ResultadoRecepcion(estado, motivo)

    # --- lectura estructural del paquete
    try:
        p = cargar_paquete(ruta)
        modo = p.get("modo", MODO_HIBRIDO)
        if modo not in MODOS:
            raise ValueError("modo desconocido")
        asimetrico = modo == MODO_ASIMETRICO
        mensaje_cifrado = b64d(p["mensaje_cifrado"])
        password_cifrado = None if asimetrico else b64d(p["password_cifrado"])
        h384_esperado = str(p["hash_sha384_original"])
        h512_esperado = str(p["hash_sha512_cifrado"])
        hb2_esperado = str(p["hash_blake2"])
        tipo = p.get("tipo", "texto")
    except Exception as e:  # JSON malformado, base64 inválido, campos faltantes
        return descartar("INVALIDO", f"Paquete con formato inválido: {type(e).__name__}")

    emisor = p.get("emisor", {})
    info(f"Emisor declarado: host={emisor.get('host')} mac={emisor.get('mac')} fecha={p.get('fecha')}")
    if asimetrico:
        info("Modo ASIMÉTRICO: el mensaje viene cifrado directamente con RSA (contenido corto)")
    else:
        info("Modo SIMÉTRICO (híbrido): mensaje cifrado con Camellia; password cifrado con RSA")

    # --- Paso 9: validación BLAKE2 de lo cifrado con RSA
    bloque_rsa = mensaje_cifrado if asimetrico else password_cifrado
    paso(9, "Validando hash BLAKE2 del " + ("bloque cifrado con RSA" if asimetrico else "password cifrado"))
    hb2 = cripto.blake2(bloque_rsa)
    info(f"esperado : {hb2_esperado[:64]}...")
    info(f"calculado: {hb2[:64]}...")
    if not cripto.hashes_iguales(hb2, hb2_esperado):
        resaltar("COMUNICACIÓN ALTERADA: " + ("el bloque RSA" if asimetrico else "el password cifrado")
                 + " fue modificado", False)
        return descartar("ALTERADO", "Hash BLAKE2 no coincide: comunicación alterada")
    ok("BLAKE2 correcto")

    # --- Paso 10: extracción del password con la llave privada
    if asimetrico:
        paso(10, "Extracción del password: no aplica en modo asimétrico (no hay password)")
        password = None
    else:
        paso(10, "Extrayendo password: descifrado RSA-OAEP con la llave privada")
        try:
            password = cripto.descifrar_rsa(llave_privada, password_cifrado)
        except Exception:
            resaltar("COMUNICACIÓN ALTERADA: el password no corresponde a esta llave", False)
            return descartar("ALTERADO", "No se pudo descifrar el password con la llave privada")
        ok("Password extraído (no se muestra ni se almacena)")

    # --- Paso 11: validación SHA-512 del mensaje cifrado
    paso(11, "Validando hash SHA-512 del mensaje cifrado")
    h512 = cripto.sha512(mensaje_cifrado)
    info(f"esperado : {h512_esperado[:64]}...")
    info(f"calculado: {h512[:64]}...")
    if not cripto.hashes_iguales(h512, h512_esperado):
        resaltar("ERROR: el mensaje cifrado fue alterado (SHA-512)", False)
        return descartar("ERROR_SHA512", "Hash SHA-512 del mensaje cifrado no coincide")
    ok("SHA-512 correcto")

    # --- Paso 12: descifrado del mensaje y eliminación del archivo cifrado
    try:
        if asimetrico:
            paso(12, "Descifrado asimétrico del mensaje: RSA-OAEP con la llave privada")
            contenido = cripto.descifrar_rsa(llave_privada, mensaje_cifrado)
        else:
            paso(12, "Descifrando el mensaje (Camellia-256) con el password extraído")
            contenido = cripto.descifrar_camellia(mensaje_cifrado, password)
    except Exception:
        resaltar("ERROR: no se pudo descifrar el mensaje", False)
        return descartar("ALTERADO", "Fallo al descifrar con " + ("RSA" if asimetrico else "Camellia"))
    finally:
        del password
    parcial = salida / f".extrayendo_{int(time.time() * 1000)}.tmp"
    fd = os.open(parcial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(contenido)
    ok(f"Mensaje descifrado ({len(contenido)} bytes)")
    borrado_seguro(ruta)
    ok(f"Archivo cifrado eliminado de forma segura ({ruta.name})")

    # --- Paso 13: validación SHA-384 final
    paso(13, "Validando hash SHA-384 del mensaje original (integridad absoluta)")
    h384 = cripto.sha384(contenido)
    info(f"esperado : {h384_esperado[:64]}...")
    info(f"calculado: {h384[:64]}...")
    if not cripto.hashes_iguales(h384, h384_esperado):
        borrado_seguro(parcial)
        resaltar("VULNERACIÓN DETECTADA: el contenido no es el original. Mensaje eliminado.", False)
        bitacora.registrar("RECHAZADO", estado="VULNERADO", sha384_esperado=h384_esperado[:16])
        return ResultadoRecepcion("VULNERADO", "Hash SHA-384 no coincide: vulneración")
    ok("SHA-384 correcto")

    if tipo == "archivo":
        destino = _destino_unico(preparar_directorio_privado(salida / "archivos"),
                                 nombre_seguro(p.get("nombre_archivo") or "archivo_recibido"))
        texto = None
    else:
        destino = _destino_unico(preparar_directorio_privado(salida / "mensajes"),
                                 f"mensaje_{time.strftime('%Y%m%d_%H%M%S')}.txt")
        texto = contenido.decode("utf-8", errors="replace")
    os.replace(parcial, destino)

    resaltar("INTEGRIDAD VERIFICADA — SISTEMA LISTO", True)
    bitacora.registrar("ACEPTADO", tipo=tipo, sha384=h384[:16], salida=destino.name)
    return ResultadoRecepcion("LISTO", "Mensaje íntegro y descifrado", destino, texto)
