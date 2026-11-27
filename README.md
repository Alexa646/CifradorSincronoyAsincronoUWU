# SecureComm — Sistema de comunicación segura

Envía un mensaje de texto o un documento de cualquier extensión de un equipo
**emisor** a un equipo **receptor**, cifrado y con tres capas de verificación
de integridad (BLAKE2b, SHA-512, SHA-384).

El modo de cifrado se elige solo, según el tamaño del contenido:

- **Hasta 318 bytes** (cabe en RSA-3072): modo **asimétrico**; el mensaje se
  cifra directamente con RSA.
- **Más de 318 bytes**: modo **simétrico**; el mensaje se cifra solo con
  Camellia-256 y RSA se usa únicamente para proteger el password.

La arquitectura, el protocolo y el modelo de amenazas están en
[docs/ARQUITECTURA.md](docs/ARQUITECTURA.md).

## Requisitos

- Python 3.10 o superior
- Biblioteca `cryptography` (versión 41 o superior)

Primero compruebe si ya la tiene (en Ubuntu suele venir instalada):

```bash
python3 -c "import cryptography; print(cryptography.__version__)"
```

Si imprime una versión, no hay nada que instalar. Si no, según el sistema:

- **Ubuntu / Debian:** `pip install` falla con `externally-managed-environment`
  (PEP 668). Instale el paquete del sistema:

  ```bash
  sudo apt install python3-cryptography
  ```

- **Windows / macOS**, o si prefiere un entorno virtual en Linux:

  ```bash
  python3 -m venv .venv
  source .venv/bin/activate        # Windows: .venv\Scripts\activate
  pip install -r requirements.txt
  ```

  Con el entorno activado, ejecute los programas con `python` en lugar de
  `python3`.

Funciona en Linux, macOS y Windows. La captura de la MAC usa `ip neigh` o
`/proc/net/arp` en Linux y `arp` en los demás sistemas.

## Uso rápido

### 1. Receptor: crear las llaves (solo una vez)

```bash
python3 receptor.py generar-llaves
```

Pide una **frase de paso** de al menos 10 caracteres. La llave privada se
guarda cifrada con esa frase en `datos_receptor/llaves/`, con permisos 0600.

### 2. Receptor: esperar mensajes

```bash
python3 receptor.py escuchar
```

Muestra la **huella** de la llave pública, por ejemplo `71AA:F174:...`.
Dígasela al emisor por otro canal (en persona o por teléfono).

### 3. Emisor: enviar

```bash
python3 emisor.py
```

El programa:

1. Pide la IP del receptor, captura su MAC y solicita su llave pública. Usted
   confirma que la huella coincide.
2. Le deja escribir un mensaje o elegir un documento.
3. Calcula los hashes, cifra y envía el paquete.
4. Muestra lo que respondió el receptor: `LISTO`, `ALTERADO`, `ERROR_SHA512`
   o `VULNERADO`.

También puede pasar todo por parámetros:

```bash
python3 emisor.py --ip 192.168.1.20 --mensaje "Reunión a las 10"
python3 emisor.py --ip 192.168.1.20 --archivo contrato.pdf
```

Para forzar el modo simétrico aunque el mensaje sea corto, agregue `--modo hibrido`.

### Modo sin red (memoria USB, correo, etc.)

```bash
python3 emisor.py --llave-publica receptor_publica.pem --archivo foto.jpg --guardar envio.scomm
python3 receptor.py procesar envio.scomm
```

## Demostración de detección de ataques

`--simular-ataque` altera el paquete en tránsito para mostrar cada validación:

| Opción | Qué altera | Lo detecta | Resultado |
|---|---|---|---|
| `blake2` | 1 bit de lo cifrado con RSA (password o mensaje corto) | Paso 9 | `ALTERADO`; el mensaje se borra |
| `sha512` | 1 bit del mensaje cifrado | Paso 11 | `ERROR_SHA512`; el mensaje se borra |
| `sha384` | el hash del original (contenido suplantado) | Paso 13 | `VULNERADO`; el mensaje se borra |

```bash
python3 emisor.py --ip 127.0.0.1 --mensaje "prueba" --simular-ataque sha512
```

## Prueba automática

```bash
bash pruebas/prueba_integral.sh
```

Usa llaves temporales en un directorio aislado. Comprueba envíos válidos en
los dos modos (incluido el límite de 318/319 bytes), los tres ataques en cada modo, que el documento llegue idéntico byte a byte y que
no queden paquetes cifrados en disco.

## Estructura

```
emisor.py              Interfaz del emisor (pasos 1–6 y envío)
receptor.py            Interfaz del receptor (llaves, servidor, pasos 9–13)
scomm/cripto.py        Primitivas: SHA-384/512, BLAKE2b, Camellia, RSA-OAEP, PBKDF2
scomm/paquete.py       Formato .scomm, construcción del paquete y simulación de ataques
scomm/receptor_core.py Almacén de llaves y validación paso a paso
scomm/red.py           Tramas TCP y obtención de la MAC
scomm/util.py          Consola, bitácora sin secretos, borrado seguro
docs/ARQUITECTURA.md   Documentación técnica y de seguridad
pruebas/               Prueba integral
```

Los directorios `datos_emisor/` y `datos_receptor/` se crean al ejecutar el
programa y **no deben compartirse** (están en `.gitignore`).
# CifradorSincronoyAsincronoUWU
# Encriptador-de-mensajes
# Encriptador-de-mensajes
