#!/usr/bin/env python3
"""
SecureComm — RECEPTOR

Uso:
  python3 receptor.py generar-llaves            # crea el par RSA (privada cifrada con frase)
  python3 receptor.py huella                    # muestra la huella de la llave pública
  python3 receptor.py escuchar [--puerto 5050]  # atiende al emisor por la red
  python3 receptor.py procesar archivo.scomm    # valida y extrae un paquete recibido por otro medio
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from pathlib import Path

from scomm import red
from scomm.receptor_core import AlmacenLlaves, procesar_paquete
from scomm.util import Bitacora, alerta, info, ok, preparar_directorio_privado, titulo

BASE = Path(__file__).resolve().parent / "datos_receptor"


def atender_conexion(conn: socket.socket, direccion, almacen: AlmacenLlaves, privada,
                     bitacora: Bitacora) -> None:
    ip = direccion[0]
    conn.settimeout(900)  # da tiempo al emisor a redactar/elegir el mensaje
    entrantes = preparar_directorio_privado(BASE / "entrantes")
    with conn:
        while True:
            try:
                trama = red.recibir_trama(conn)
            except (ConnectionError, socket.timeout):
                return
            tipo = trama.get("tipo")

            if tipo == "SOLICITAR_LLAVE":
                titulo(f"Solicitud de llave pública desde {ip}")
                mac, origen = red.obtener_mac(ip)
                info(f"MAC de la contraparte: {mac or 'desconocida'} ({origen})")
                red.enviar_trama(conn, {
                    "tipo": "LLAVE_PUBLICA",
                    "pem": almacen.pem_publica().decode(),
                    "huella": almacen.huella(),
                    "mac": red.mac_local(),
                })
                ok(f"Llave pública enviada (huella {almacen.huella()})")
                bitacora.registrar("LLAVE_ENTREGADA", ip=ip, mac=mac)

            elif tipo == "PAQUETE":
                titulo(f"Paquete recibido desde {ip}")
                ruta = entrantes / f"paquete_{time.strftime('%Y%m%d_%H%M%S')}_{os.getpid()}.scomm"
                fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(trama.get("paquete", {}), f)
                info(f"Guardado como {ruta.name}")
                bitacora.registrar("PAQUETE_RECIBIDO", ip=ip, archivo=ruta.name)
                res = procesar_paquete(ruta, privada, BASE / "recibidos", bitacora)
                if res.texto is not None:
                    print("──── Mensaje ────\n" + res.texto + "\n─────────────────")
                if res.ruta_salida:
                    ok(f"Guardado en: {res.ruta_salida}")
                red.enviar_trama(conn, {"tipo": "RESULTADO", "estado": res.estado, "detalle": res.detalle})
                return
            else:
                red.enviar_trama(conn, {"tipo": "ERROR", "detalle": "Solicitud desconocida"})
                return


def cmd_escuchar(args) -> None:
    almacen = AlmacenLlaves(BASE)
    if not almacen.existe():
        sys.exit("No hay llaves. Ejecute primero: python3 receptor.py generar-llaves")
    privada = almacen.cargar_privada()
    bitacora = Bitacora(BASE / "bitacora.log")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.puerto))
    srv.listen(5)
    titulo("RECEPTOR SecureComm en espera")
    info(f"Escuchando en {args.host}:{args.puerto}   (Ctrl+C para salir)")
    info(f"Huella de la llave pública: {almacen.huella()}")
    info("Comunique esta huella al emisor por un canal distinto (voz, en persona).")
    try:
        while True:
            conn, direccion = srv.accept()
            try:
                atender_conexion(conn, direccion, almacen, privada, bitacora)
            except Exception as e:  # una conexión defectuosa no debe tumbar el servicio
                alerta(f"Error atendiendo a {direccion[0]}: {type(e).__name__}: {e}")
            if args.una_vez:
                break
    except KeyboardInterrupt:
        print("\nReceptor detenido.")
    finally:
        srv.close()


def cmd_procesar(args) -> None:
    almacen = AlmacenLlaves(BASE)
    if not almacen.existe():
        sys.exit("No hay llaves. Ejecute primero: python3 receptor.py generar-llaves")
    privada = almacen.cargar_privada()
    titulo(f"Procesando {args.archivo}")
    res = procesar_paquete(Path(args.archivo), privada, BASE / "recibidos", Bitacora(BASE / "bitacora.log"))
    if res.texto is not None:
        print("──── Mensaje ────\n" + res.texto + "\n─────────────────")
    if res.ruta_salida:
        ok(f"Guardado en: {res.ruta_salida}")
    sys.exit(0 if res.exito else 2)


def cmd_generar(args) -> None:
    almacen = AlmacenLlaves(BASE)
    if almacen.existe() and not args.forzar:
        sys.exit("Ya existen llaves. Para reemplazarlas ejecute:\n  python3 receptor.py generar-llaves --forzar\n(los paquetes cifrados con la llave anterior ya no podrán abrirse).\nSi recuerda la frase de paso, no necesita regenerarlas: use  python3 receptor.py escuchar")
    titulo("Generación del par de llaves RSA")
    almacen.generar()
    Bitacora(BASE / "bitacora.log").registrar("LLAVES_GENERADAS", huella=almacen.huella())


def cmd_huella(args) -> None:
    almacen = AlmacenLlaves(BASE)
    if not almacen.existe():
        sys.exit("No hay llaves generadas.")
    print(almacen.huella())


def main() -> None:
    ap = argparse.ArgumentParser(description="SecureComm — receptor")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generar-llaves")
    g.add_argument("--forzar", action="store_true")
    g.set_defaults(func=cmd_generar)
    sub.add_parser("huella").set_defaults(func=cmd_huella)
    e = sub.add_parser("escuchar")
    e.add_argument("--host", default="0.0.0.0")
    e.add_argument("--puerto", type=int, default=red.PUERTO_DEFECTO)
    e.add_argument("--una-vez", action="store_true", help="atender una sola conexión y salir")
    e.set_defaults(func=cmd_escuchar)
    p = sub.add_parser("procesar")
    p.add_argument("archivo")
    p.set_defaults(func=cmd_procesar)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
