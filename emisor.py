#!/usr/bin/env python3
"""
SecureComm — EMISOR

Uso interactivo (pide todo por pantalla):
  python3 emisor.py

Uso con parámetros:
  python3 emisor.py --ip 192.168.1.20 --mensaje "Hola"
  python3 emisor.py --ip 192.168.1.20 --archivo informe.pdf
  python3 emisor.py --ip 192.168.1.20 --archivo foto.png --guardar copia.scomm
  python3 emisor.py --ip 127.0.0.1 --mensaje "x" --simular-ataque sha512   # demostración

Sin red (genera un .scomm para entregarlo por otro medio):
  python3 emisor.py --llave-publica receptor_publica.pem --mensaje "Hola" --guardar salida.scomm
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path

from scomm import cripto, red
from scomm.paquete import (MODO_ASIMETRICO, construir_paquete, elegir_modo, guardar_paquete,
                           simular_ataque)
from scomm.util import Bitacora, alerta, info, ok, paso, resaltar, titulo

BASE = Path(__file__).resolve().parent / "datos_emisor"
CONOCIDAS = BASE / "llaves_conocidas.json"


# ------------------------------------------------------ pinning de llaves
def _cargar_conocidas() -> dict:
    try:
        return json.loads(CONOCIDAS.read_text())
    except (OSError, ValueError):
        return {}


def verificar_huella(ip: str, huella: str, confiar: bool) -> bool:
    """
    TOFU (trust on first use): la primera vez se pide confirmar la huella por
    otro canal; después, si la llave de esa IP cambia, se alerta de posible MITM.
    """
    conocidas = _cargar_conocidas()
    previa = conocidas.get(ip)
    if previa and previa != huella:
        resaltar("¡LA LLAVE PÚBLICA DE ESTE RECEPTOR CAMBIÓ! Posible ataque de intermediario", False)
        info(f"huella guardada : {previa}")
        info(f"huella recibida : {huella}")
        if confiar or input("¿Aceptar la nueva llave de todos modos? (escriba SI): ").strip() != "SI":
            return False
    elif not previa:
        info(f"Huella recibida: {huella}")
        if not confiar:
            r = input("   ¿Coincide con la huella que le dio el receptor por otro canal? (s/n): ")
            if r.strip().lower() not in ("s", "si", "sí"):
                return False
    else:
        ok(f"Huella coincide con la registrada previamente ({huella})")
    conocidas[ip] = huella
    BASE.mkdir(parents=True, exist_ok=True)
    CONOCIDAS.write_text(json.dumps(conocidas, indent=2))
    return True


# ------------------------------------------------------- captura contenido
def capturar_contenido(args) -> tuple[bytes, str, str | None]:
    if args.mensaje is not None:
        return args.mensaje.encode("utf-8"), "texto", None
    if args.archivo:
        ruta = Path(args.archivo).expanduser()
        return ruta.read_bytes(), "archivo", ruta.name

    while True:
        print("\n   1) Escribir un mensaje\n   2) Elegir un documento (cualquier extensión)")
        opcion = input("   Opción: ").strip()
        if opcion == "1":
            print("   Escriba el mensaje. Termine con una línea que contenga solo un punto (.)")
            lineas = []
            while (linea := input()) != ".":
                lineas.append(linea)
            texto = "\n".join(lineas)
            if texto:
                return texto.encode("utf-8"), "texto", None
            print("   El mensaje está vacío.")
        elif opcion == "2":
            ruta = _elegir_archivo()
            if ruta and ruta.is_file():
                return ruta.read_bytes(), "archivo", ruta.name
            print("   Archivo no encontrado.")


def _elegir_archivo() -> Path | None:
    """Intenta abrir un diálogo gráfico; si no hay entorno gráfico, pide la ruta."""
    try:
        import tkinter
        from tkinter import filedialog
        raiz = tkinter.Tk()
        raiz.withdraw()
        nombre = filedialog.askopenfilename(title="Documento a enviar")
        raiz.destroy()
        if nombre:
            return Path(nombre)
    except Exception:
        pass
    texto = input("   Ruta del documento: ").strip().strip("'\"")
    return Path(texto).expanduser() if texto else None


# ------------------------------------------------------------- principal
def main() -> None:
    ap = argparse.ArgumentParser(description="SecureComm — emisor")
    ap.add_argument("--ip", help="IP (o nombre) del receptor")
    ap.add_argument("--puerto", type=int, default=red.PUERTO_DEFECTO)
    grupo = ap.add_mutually_exclusive_group()
    grupo.add_argument("--mensaje", help="texto a enviar")
    grupo.add_argument("--archivo", help="documento a enviar (cualquier extensión)")
    ap.add_argument("--guardar", help="guardar también una copia del paquete .scomm")
    ap.add_argument("--llave-publica", help="modo sin red: PEM del receptor (requiere --guardar)")
    ap.add_argument("--modo", choices=["auto", "asimetrico", "hibrido"], default="auto",
                    help="auto (por defecto): asimétrico si cabe en RSA, híbrido si no")
    ap.add_argument("--confiar", action="store_true", help="no pedir confirmación de la huella")
    ap.add_argument("--simular-ataque", choices=["blake2", "sha512", "sha384"],
                    help="altera el paquete en tránsito para demostrar la detección")
    args = ap.parse_args()
    bitacora = Bitacora(BASE / "bitacora.log")

    titulo("EMISOR SecureComm")
    conn = None

    # ---------------- Paso 1: IP, MAC y llave pública
    paso(1, "Intercambio y red")
    if args.llave_publica:
        if not args.guardar:
            sys.exit("En modo sin red indique --guardar <archivo.scomm>")
        pem = Path(args.llave_publica).read_bytes()
        llave_publica = cripto.pem_a_publica(pem)
        info(f"Llave pública cargada de archivo. Huella: {cripto.huella(pem)}")
        ip, mac = None, None
    else:
        while True:
            texto_ip = args.ip or input("   IP del receptor: ")
            try:
                ip = red.resolver_host(texto_ip)
                break
            except (ValueError, OSError):
                print("   IP inválida.")
                if args.ip:
                    sys.exit(1)
        try:
            conn = socket.create_connection((ip, args.puerto), timeout=10)
            conn.settimeout(900)
        except OSError as e:
            sys.exit(f"No se pudo conectar con {ip}:{args.puerto} -> {e}")
        ok(f"Conectado con {ip}:{args.puerto}")

        mac, origen = red.obtener_mac(ip)
        if mac:
            ok(f"MAC de la contraparte: {mac}  ({origen})")
        else:
            alerta(f"MAC de la contraparte: {origen}")

        red.enviar_trama(conn, {"tipo": "SOLICITAR_LLAVE"})
        resp = red.recibir_trama(conn)
        if resp.get("tipo") != "LLAVE_PUBLICA":
            sys.exit("Respuesta inesperada del receptor.")
        pem = resp["pem"].encode()
        llave_publica = cripto.pem_a_publica(pem)
        huella = cripto.huella(pem)          # se recalcula: no se confía en la que envía la red
        ok(f"Llave pública RSA-{llave_publica.key_size} recibida")

        mac_declarada = resp.get("mac")
        if mac and mac_declarada and mac != mac_declarada and "local" not in origen:
            alerta(f"La MAC observada ({mac}) difiere de la declarada por el receptor ({mac_declarada}).")
            alerta("Podría ser un router intermedio o un ARP spoofing; verifique la huella con cuidado.")

        if not verificar_huella(ip, huella, args.confiar):
            bitacora.registrar("LLAVE_RECHAZADA", ip=ip, huella=huella)
            conn.close()
            sys.exit("Envío cancelado: la llave pública no fue verificada.")
        bitacora.registrar("LLAVE_ACEPTADA", ip=ip, mac=mac, huella=huella)

    # ---------------- Paso 2: captura del contenido
    paso(2, "Captura de contenido")
    contenido, tipo, nombre = capturar_contenido(args)
    ok(f"{'Mensaje' if tipo == 'texto' else 'Documento ' + repr(nombre)} capturado: {len(contenido)} bytes")

    # ---------------- Selección automática del modo de cifrado
    titulo("Selección del modo de cifrado")
    capacidad = cripto.capacidad_rsa(llave_publica)
    try:
        modo = elegir_modo(len(contenido), llave_publica, args.modo)
    except ValueError as e:
        if conn:
            conn.close()
        sys.exit(str(e))
    info(f"Tamaño del contenido: {len(contenido)} bytes | capacidad de RSA-{llave_publica.key_size}-OAEP: "
         f"{capacidad} bytes")
    if modo == MODO_ASIMETRICO:
        ok("Cabe en un bloque RSA -> modo ASIMÉTRICO: el mensaje se cifra directamente con RSA")
    elif len(contenido) > capacidad:
        ok("No cabe en un bloque RSA -> modo SIMÉTRICO (híbrido): el mensaje se cifra solo con Camellia;")
        info("RSA se usa únicamente para proteger el password de Camellia")
    else:
        ok("Modo SIMÉTRICO (híbrido) forzado con --modo hibrido")

    # ---------------- Pasos 3-6
    r = construir_paquete(contenido, llave_publica, tipo, nombre, red.mac_local(), modo)
    paso(3, "Hash SHA-384 del mensaje original")
    info(r.hash_sha384)
    if modo == MODO_ASIMETRICO:
        paso(4, "Cifrado asimétrico: mensaje con RSA-OAEP (llave pública recibida)")
        ok(f"Mensaje cifrado con RSA: {r.bytes_cifrado} bytes | no se genera password")
    else:
        paso(4, "Cifrado: mensaje con Camellia-256-CBC; password con RSA-OAEP (llave pública)")
        ok(f"Mensaje cifrado: {r.bytes_cifrado} bytes | password aleatorio de 256 bits cifrado con RSA")
    paso(5, "Hash SHA-512 del mensaje cifrado")
    info(r.hash_sha512)
    if modo == MODO_ASIMETRICO:
        paso(6, "Hash BLAKE2b del bloque cifrado con RSA (en este modo no hay password)")
    else:
        paso(6, "Hash BLAKE2b del password cifrado")
    info(r.hash_blake2)

    paquete = r.paquete
    if args.simular_ataque:
        alerta(f"SIMULACIÓN: alterando el paquete en tránsito (objetivo: {args.simular_ataque})")
        paquete = simular_ataque(paquete, args.simular_ataque)

    if args.guardar:
        ruta = guardar_paquete(paquete, Path(args.guardar))
        ok(f"Copia del paquete guardada en {ruta}")

    # ---------------- Envío
    if conn:
        titulo("Envío")
        red.enviar_trama(conn, {"tipo": "PAQUETE", "paquete": paquete})
        ok("Paquete enviado; esperando validación del receptor...")
        try:
            res = red.recibir_trama(conn)
        finally:
            conn.close()
        estado = res.get("estado")
        bitacora.registrar("ENVIO", ip=ip, estado=estado, sha384=r.hash_sha384[:16])
        resaltar(f"Receptor: {estado} — {res.get('detalle')}", estado == "LISTO")
        sys.exit(0 if estado == "LISTO" else 2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nCancelado.")
