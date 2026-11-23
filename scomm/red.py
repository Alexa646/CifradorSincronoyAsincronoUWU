"""
Capa de red: tramas TCP con prefijo de longitud, y obtención de direcciones MAC.
"""
from __future__ import annotations

import ipaddress
import json
import platform
import re
import socket
import struct
import subprocess
import uuid
from pathlib import Path

PUERTO_DEFECTO = 5050
TAM_MAX_TRAMA = 512 * 1024 * 1024        # 512 MiB: límite contra agotamiento de memoria
_MAC_RE = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")


# ------------------------------------------------------------------ tramas
def enviar_trama(sock: socket.socket, obj: dict) -> None:
    datos = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack(">I", len(datos)) + datos)


def _recibir_exacto(sock: socket.socket, n: int) -> bytes:
    partes, faltan = [], n
    while faltan:
        trozo = sock.recv(min(faltan, 1 << 20))
        if not trozo:
            raise ConnectionError("La conexión se cerró antes de tiempo")
        partes.append(trozo)
        faltan -= len(trozo)
    return b"".join(partes)


def recibir_trama(sock: socket.socket) -> dict:
    (longitud,) = struct.unpack(">I", _recibir_exacto(sock, 4))
    if longitud > TAM_MAX_TRAMA:
        raise ValueError(f"Trama demasiado grande ({longitud} bytes)")
    return json.loads(_recibir_exacto(sock, longitud).decode("utf-8"))


# --------------------------------------------------------------------- IP
def validar_ip(texto: str) -> str:
    """Devuelve la IP normalizada o lanza ValueError."""
    return str(ipaddress.ip_address(texto.strip()))


def resolver_host(texto: str) -> str:
    """Acepta una IP o un nombre de host y devuelve la IP."""
    try:
        return validar_ip(texto)
    except ValueError:
        return socket.gethostbyname(texto.strip())


# -------------------------------------------------------------------- MAC
def _formatear_mac(mac: str) -> str:
    return mac.replace("-", ":").lower()


def mac_local() -> str:
    n = uuid.getnode()
    return ":".join(f"{(n >> s) & 0xff:02x}" for s in range(40, -1, -8))


def _ips_locales() -> set[str]:
    ips = {"127.0.0.1", "::1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0])
    except OSError:
        pass
    try:
        # IP de salida por defecto (no envía paquetes: UDP sin datos)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return ips


def _ejecutar(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def obtener_mac(ip: str) -> tuple[str | None, str]:
    """
    Obtiene la MAC de la contraparte. Debe llamarse DESPUÉS de haber
    establecido contacto TCP, para que la tabla ARP/vecinos ya tenga la entrada.

    Devuelve (mac, origen). mac es None si no se pudo determinar
    (p.ej. la contraparte está detrás de un router: ARP sólo ve el segmento local).
    """
    if ip in _ips_locales() or ipaddress.ip_address(ip).is_loopback:
        return mac_local(), "interfaz local (misma máquina)"

    sistema = platform.system()
    if sistema == "Linux":
        salida = _ejecutar(["ip", "neigh", "show", ip])
        m = _MAC_RE.search(salida)
        if m:
            return _formatear_mac(m.group(0)), "tabla de vecinos (ip neigh)"
        try:
            for linea in Path("/proc/net/arp").read_text().splitlines()[1:]:
                campos = linea.split()
                if campos and campos[0] == ip and campos[3] != "00:00:00:00:00:00":
                    return _formatear_mac(campos[3]), "/proc/net/arp"
        except OSError:
            pass

    salida = _ejecutar(["arp", "-n", ip] if sistema != "Windows" else ["arp", "-a", ip])
    m = _MAC_RE.search(salida)
    if m:
        return _formatear_mac(m.group(0)), "tabla ARP (arp)"
    return None, "no disponible (¿la contraparte está fuera del segmento local?)"
