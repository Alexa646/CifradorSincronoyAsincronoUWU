"""Utilidades comunes: consola, bitácora y borrado seguro."""
from __future__ import annotations

import datetime as _dt
import os
import sys
from pathlib import Path

_COLOR = sys.stdout.isatty() and os.name != "nt"


def _c(codigo: str, texto: str) -> str:
    return f"\033[{codigo}m{texto}\033[0m" if _COLOR else texto


def titulo(texto: str) -> None:
    print("\n" + _c("1;36", f"══ {texto} " + "═" * max(0, 60 - len(texto))))


def paso(n: int | str, texto: str) -> None:
    print(_c("1;34", f"[Paso {n}]") + f" {texto}")


def ok(texto: str) -> None:
    print("   " + _c("1;32", "[OK] ") + texto)


def info(texto: str) -> None:
    print("   " + _c("0;37", "· ") + texto)


def alerta(texto: str) -> None:
    print("   " + _c("1;31", "[ALERTA] ") + texto)


def resaltar(texto: str, exito: bool) -> None:
    color = "1;42;30" if exito else "1;41;37"
    print("\n" + _c(color, f"  {texto}  ") + "\n")


def ahora() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


class Bitacora:
    """
    Registro de eventos de seguridad. Nunca registra secretos: ni passwords,
    ni contenido de mensajes, ni llaves privadas; sólo hashes y resultados.
    """

    def __init__(self, ruta: Path):
        self.ruta = ruta
        ruta.parent.mkdir(parents=True, exist_ok=True)

    def registrar(self, evento: str, **datos) -> None:
        extra = " ".join(f"{k}={v}" for k, v in datos.items())
        with open(self.ruta, "a", encoding="utf-8") as f:
            f.write(f"{ahora()} {evento} {extra}\n")
        try:
            os.chmod(self.ruta, 0o600)
        except OSError:
            pass


def borrado_seguro(ruta: Path, pasadas: int = 3) -> bool:
    """
    Sobrescribe el archivo con datos aleatorios antes de eliminarlo para
    dificultar su recuperación forense. (En SSD/sistemas con copy-on-write
    la garantía es limitada; ver documentación.)
    """
    ruta = Path(ruta)
    if not ruta.exists():
        return False
    try:
        tam = ruta.stat().st_size
        with open(ruta, "r+b", buffering=0) as f:
            for _ in range(pasadas):
                f.seek(0)
                restante = tam
                while restante:
                    bloque = min(restante, 1 << 20)
                    f.write(os.urandom(bloque))
                    restante -= bloque
                os.fsync(f.fileno())
    finally:
        ruta.unlink(missing_ok=True)
    return True


def preparar_directorio_privado(ruta: Path) -> Path:
    ruta.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(ruta, 0o700)
    except OSError:
        pass
    return ruta


def nombre_seguro(nombre: str) -> str:
    """Evita path traversal: se queda sólo con el nombre base y caracteres seguros."""
    base = Path(nombre.replace("\\", "/")).name
    limpio = "".join(ch for ch in base if ch.isalnum() or ch in "._- ()")
    limpio = limpio.lstrip(".")
    return limpio or "archivo_recibido"
