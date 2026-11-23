# SecureComm — Arquitectura y documentación de seguridad

> **Clasificación del documento:** uso interno / académico.
> Este documento describe el diseño y **no contiene** llaves, frases de paso,
> passwords, direcciones reales ni contenido de mensajes. Todos los valores de
> ejemplo son ficticios. Ver §8, "Manejo seguro de esta documentación".

---

## 1. Visión general

SecureComm elige **automáticamente** el modo de cifrado según el tamaño del
contenido:

| Contenido | Modo | Cómo se cifra el mensaje | Para qué se usa RSA |
|---|---|---|---|
| ≤ 318 bytes (cabe en un bloque RSA-3072-OAEP) | **Asimétrico** | Directamente con RSA, con la llave pública del receptor. | Para el mensaje mismo; no hay password. |
| > 318 bytes | **Simétrico (híbrido)** | Solo con Camellia-256, rápido para cualquier tamaño. | Solo para el password de Camellia (43 bytes). |

- RSA no puede cifrar bloques más grandes que su capacidad y es muy lento con
  datos largos. Por eso un contenido largo se cifra únicamente con Camellia.
- El receptor necesita el password para descifrar Camellia. Por eso, en modo
  simétrico, ese password viaja cifrado con RSA; solo la llave privada lo
  recupera.
- Tres **hashes** independientes (BLAKE2b, SHA-512 y SHA-384) verifican la
  integridad en ambos modos.

### 1.1 Cálculo del límite

RSA-OAEP con SHA-256 cifra como máximo `k − 2·hLen − 2` bytes:

- `k` es el tamaño del módulo en bytes (384 para RSA-3072).
- `hLen` es la longitud del hash (32 bytes para SHA-256).

Con RSA-3072: 384 − 64 − 2 = **318 bytes**. La función
`cripto.capacidad_rsa()` calcula el límite a partir de la llave recibida, así
que se ajusta solo si el receptor usa otro tamaño de llave. Se verificó que
318 bytes se cifran y 319 se rechazan.

`--modo hibrido` fuerza el modo simétrico aunque el contenido sea corto.
`--modo asimetrico` se rechaza si el contenido no cabe en RSA.

### 1.2 Flujo en modo simétrico (contenido largo)

```
           EMISOR                                              RECEPTOR
 ┌──────────────────────────┐                      ┌──────────────────────────────┐
 │ 1 IP → TCP → MAC (ARP)   │── SOLICITAR_LLAVE ──▶│                              │
 │   verificar huella (TOFU)│◀── LLAVE_PUBLICA ────│ llave pública RSA-3072       │
 │ 2 texto | documento      │                      │                              │
 │ 3 H384 = SHA-384(M)      │                      │ 9  BLAKE2b(Pc) == Hb2 ?      │
 │ 4 P  = aleatorio 256 bit │                      │ 10 P  = RSA⁻¹(priv, Pc)      │
 │   C  = Camellia(P, M)    │──── PAQUETE ────────▶│ 11 SHA-512(C) == H512 ?      │
 │   Pc = RSA(pub, P)       │  {C, Pc, H384,       │ 12 M' = Camellia⁻¹(P, C)     │
 │ 5 H512 = SHA-512(C)      │   H512, Hb2, meta}   │    borrado seguro del .scomm │
 │ 6 Hb2  = BLAKE2b(Pc)     │                      │ 13 SHA-384(M') == H384 ?     │
 │                          │◀──── RESULTADO ──────│    → "SISTEMA LISTO"         │
 └──────────────────────────┘                      └──────────────────────────────┘
```

### 1.3 Flujo en modo asimétrico (contenido corto)

```
 EMISOR                                   RECEPTOR
 3 H384 = SHA-384(M)                      9  BLAKE2b(C) == Hb2 ?
 4 C    = RSA(pub, M)    ── PAQUETE ──▶   10 (no aplica: no hay password)
 5 H512 = SHA-512(C)                      11 SHA-512(C) == H512 ?
 6 Hb2  = BLAKE2b(C)                      12 M' = RSA⁻¹(priv, C); borrado seguro del .scomm
                                          13 SHA-384(M') == H384 ?
```

En este modo no existe password. BLAKE2b se aplica al bloque cifrado con RSA,
que ocupa el lugar del password cifrado. Así BLAKE2 siempre protege
"lo que se cifró con RSA".

Si **cualquier** validación falla, el receptor alerta, registra el evento y
**borra de forma segura** el mensaje. El emisor recibe el estado final.

---

## 2. Componentes

| Módulo | Responsabilidad |
|---|---|
| `emisor.py` | Interfaz del emisor: pide la IP, captura la MAC, verifica la huella, captura el contenido, ejecuta los pasos 3–6 y envía el paquete. |
| `receptor.py` | Interfaz del receptor: genera las llaves, atiende las conexiones TCP, guarda el paquete entrante y llama a la validación. |
| `scomm/cripto.py` | Único punto donde se usan las primitivas criptográficas. Concentrarlas aquí facilita auditarlas. |
| `scomm/paquete.py` | Formato `.scomm`, construcción del paquete (pasos 3–6) y simulación de ataques. |
| `scomm/receptor_core.py` | `AlmacenLlaves` (llave privada protegida) y `procesar_paquete` (pasos 9–13). |
| `scomm/red.py` | Tramas TCP con prefijo de longitud y límite de tamaño; obtención de la MAC. |
| `scomm/util.py` | Bitácora sin secretos, borrado seguro y saneamiento de nombres de archivo. |

---

## 3. Algoritmos y parámetros

| Uso | Algoritmo | Parámetros | Justificación |
|---|---|---|---|
| Hash del original (paso 3) | SHA-384 | 384 bits | Familia SHA-2; inmune a *length-extension* por truncamiento. |
| Cifrado del mensaje largo (paso 4, simétrico) | **Camellia-256-CBC** | Llave de 256 bits, IV aleatorio de 128 bits, relleno PKCS#7 | Estándar ISO/IEC 18033-3 y NESSIE; seguridad equivalente a AES. |
| Derivación de la llave | PBKDF2-HMAC-SHA256 | Sal aleatoria de 128 bits, 310 000 iteraciones | Una llave nueva por mensaje aunque se repitiera el password. |
| Password | `secrets.token_urlsafe(32)` | 256 bits de entropía, nuevo en cada envío | Generado por el CSPRNG del sistema operativo. |
| Cifrado del mensaje corto (asimétrico) o del password (simétrico) | **RSA-3072-OAEP** | MGF1-SHA256, e = 65537 | 3072 bits ≈ 128 bits de seguridad (NIST SP 800-57). OAEP evita los ataques a PKCS#1 v1.5. |
| Hash del mensaje cifrado (paso 5) | SHA-512 | 512 bits | Cubre `sal ‖ IV ‖ texto cifrado`. |
| Hash del bloque cifrado con RSA (paso 6) | BLAKE2b | 512 bits | Rápido; diseño independiente de SHA-2 (diversidad de algoritmos). |
| Protección de la llave privada | PKCS#8 + `BestAvailableEncryption` | Frase de paso de ≥ 10 caracteres | La llave privada nunca está en claro en disco. |
| Huella de la llave pública | SHA-256 del PEM | Primeros 128 bits | Verificación humana por otro canal. |

Todas las comparaciones de hashes usan `hmac.compare_digest`, en tiempo
constante.

---

## 4. Protocolo de red

Se usa TCP, puerto 5050 por defecto, sobre una sola conexión. Cada trama es
`longitud (4 bytes, big-endian) ‖ JSON UTF-8`. El tamaño máximo es 512 MiB,
como protección contra el agotamiento de memoria.

1. El emisor envía `{"tipo": "SOLICITAR_LLAVE"}`.
2. El receptor responde `{"tipo": "LLAVE_PUBLICA", "pem", "huella", "mac"}`.
   El emisor **recalcula** la huella; no confía en la que llega por la red.
3. El emisor envía `{"tipo": "PAQUETE", "paquete": {...}}`.
4. El receptor responde `{"tipo": "RESULTADO", "estado", "detalle"}`.

### 4.1 Formato del paquete `.scomm`

```json
{
  "version": 2,
  "modo": "asimetrico | hibrido",
  "tipo": "texto | archivo",
  "nombre_archivo": "informe.pdf | null",
  "fecha": "2026-01-01T12:00:00-06:00",
  "emisor": {"host": "equipo-a", "mac": "aa:bb:cc:dd:ee:ff"},
  "algoritmos": {"...": "..."},
  "mensaje_cifrado":      "asimétrico: base64( RSA-OAEP(mensaje) ) | híbrido: base64( sal[16] ‖ IV[16] ‖ Camellia-CBC )",
  "password_cifrado":     "asimétrico: null | híbrido: base64( RSA-OAEP(password) )",
  "hash_sha384_original": "hex",
  "hash_sha512_cifrado":  "hex",
  "hash_blake2":          "hex (BLAKE2b del bloque cifrado con RSA)"
}
```

### 4.2 Captura de la MAC (paso 1)

La MAC se consulta **después** de abrir la conexión TCP. Así la tabla
ARP/vecinos del sistema operativo ya tiene la entrada de la contraparte. El
orden de consulta es:

1. `ip neigh`
2. `/proc/net/arp`
3. `arp`

Si la contraparte es la misma máquina, se usa la MAC de la interfaz local.

El receptor declara su propia MAC y el emisor la compara con la observada por
ARP. Una diferencia puede indicar un router intermedio o un **ARP spoofing**.

Limitación: ARP solo funciona dentro del mismo segmento de red. Si hay un
router de por medio, se obtiene la MAC del router o ninguna, y el sistema lo
informa.

---

## 5. Pasos del receptor y correspondencia con la especificación

| Paso | Acción | Si falla |
|---|---|---|
| **9** | `BLAKE2b(bloque RSA) == hash_blake2`. El bloque RSA es el password cifrado (simétrico) o el mensaje cifrado (asimétrico). | Muestra "COMUNICACIÓN ALTERADA", hace el borrado seguro del paquete y devuelve `ALTERADO`. |
| **10** | Simétrico: extrae el password con RSA-OAEP y la llave privada. Asimétrico: no aplica, porque no hay password. | Se trata como comunicación alterada y se borra el paquete. |
| **11** | `SHA-512(mensaje_cifrado) == hash_sha512_cifrado` | Muestra un error, borra el paquete y devuelve `ERROR_SHA512`. |
| **12** | Descifra el mensaje: con Camellia (simétrico) o con RSA y la llave privada (asimétrico). Lo escribe en un archivo temporal 0600 y luego hace el **borrado seguro del archivo cifrado**. | Borra el paquete. |
| **13** | `SHA-384(mensaje) == hash_sha384_original` | Muestra "VULNERACIÓN", borra el archivo temporal y devuelve `VULNERADO`. |
| OK | Mueve el resultado a `recibidos/` y muestra **"INTEGRIDAD VERIFICADA — SISTEMA LISTO"**. | — |

El orden va del hash más barato al más costoso. Así se rechaza lo antes
posible cualquier paquete manipulado, antes de gastar CPU en RSA o en PBKDF2.

---

## 6. Controles de seguridad implementados

| Amenaza | Control |
|---|---|
| Lectura del mensaje en tránsito | Camellia-256 con una llave nueva por mensaje; el password viaja cifrado con RSA-OAEP. |
| Modificación del password cifrado | BLAKE2b (paso 9) y el relleno OAEP, que falla ante cualquier cambio. |
| Modificación del mensaje cifrado | SHA-512 (paso 11). |
| Contenido suplantado o daño en el descifrado | SHA-384 del original (paso 13). |
| Llave pública falsa (intermediario o MITM) | Huella verificada por otro canal y *pinning* TOFU en `datos_emisor/llaves_conocidas.json`. Si la llave de una IP cambia, se alerta. |
| ARP spoofing | Comparación entre la MAC observada y la MAC declarada. |
| Robo de la llave privada | Cifrada con la frase de paso; archivo 0600 dentro de un directorio 0700. |
| Restos en disco | Borrado seguro (3 pasadas aleatorias con `fsync`) del paquete cifrado y de los mensajes rechazados. |
| Path traversal (`../../etc/passwd`) | `nombre_seguro()` conserva solo el nombre base con caracteres permitidos. |
| Sobrescritura de archivos recibidos | Se genera un nombre único (`_1`, `_2`, ...). |
| Agotamiento de memoria | Límite de 512 MiB por trama y *timeout* de conexión. |
| Fuga por la bitácora | Solo se registran eventos, IP, MAC y prefijos de hash; nunca passwords, contenido ni llaves. |
| Ataques de temporización | Comparación de hashes en tiempo constante. |
| Llave RSA débil | Se rechazan llaves de menos de 2048 bits o que no sean RSA. |

---

## 7. Limitaciones conocidas y mejoras propuestas

Se documentan para que el análisis sea honesto:

1. **No se autentica al emisor.** Los hashes viajan junto al paquete y no
   tienen llave. Un atacante activo que conozca la llave pública del receptor
   puede fabricar un paquete propio completamente válido. El sistema garantiza
   **confidencialidad** e **integridad frente a alteraciones**, pero no el
   **origen**.
   *Mejora:* que el emisor firme el paquete con RSA-PSS o Ed25519, o
   sustituir SHA-512 por un HMAC o por un modo AEAD (Camellia-GCM no está
   disponible en `cryptography`; una opción es Encrypt-then-MAC con
   HMAC-SHA512).
2. **No hay protección contra repetición (*replay*).** Un paquete capturado
   podría reenviarse. *Mejora:* incluir un *nonce* y la fecha en datos
   firmados, y guardar en el receptor los identificadores ya vistos.
3. **El canal de control no va cifrado.** Los metadatos (nombre de archivo,
   host, MAC) viajan en claro. *Mejora:* cifrar los metadatos dentro de `C` o
   usar TLS.
4. **El borrado seguro tiene alcance limitado** en SSD (por el *wear
   leveling*) y en sistemas de archivos *copy-on-write* (btrfs, APFS).
   *Mejora:* cifrado de disco completo en el receptor.
5. **La MAC solo está disponible en el mismo segmento de red** (limitación
   propia de ARP).
6. **El receptor atiende las conexiones en serie.** Es suficiente para el
   caso de uso; podría usarse `ThreadingTCPServer`.

---

## 8. Manejo seguro de esta documentación y del sistema

- Este documento **no incluye** ningún secreto. Las huellas, MAC y hashes que
  aparecen son de ejemplo.
- Nunca se debe versionar ni compartir `datos_receptor/` ni `datos_emisor/`:
  ahí están la llave privada cifrada, las bitácoras y los mensajes recibidos.
  `.gitignore` ya los excluye.
- La frase de paso **no se escribe en ningún archivo**. La variable
  `SCOMM_FRASE` existe solo para pruebas automáticas (`pruebas/`), que usan
  llaves temporales que se destruyen al terminar.
- La huella se comunica **por un canal distinto** al de la red usada para el
  envío.
- Si sospecha que la llave privada se ha visto comprometida, ejecute
  `receptor.py generar-llaves --forzar`. Después, distribuya la nueva huella;
  los emisores verán la alerta de cambio de llave y deberán confirmarla.
- Recomendaciones para distribuir este documento: compartirlo como PDF de
  solo lectura y con control de acceso, y verificar su integridad con
  `sha384sum docs/ARQUITECTURA.md`.

---

## 9. Evidencia de pruebas

`pruebas/prueba_integral.sh` ejecuta estos escenarios. Este fue el resultado
en la máquina de desarrollo:

```
[OK]    texto corto            modo ASIMÉTRICO -> LISTO
[OK]    texto largo            modo SIMÉTRICO -> LISTO
[OK]    archivo 318 B          modo ASIMÉTRICO -> LISTO
[OK]    archivo 319 B          modo SIMÉTRICO -> LISTO
[OK]    archivo 4 KiB          modo SIMÉTRICO -> LISTO
[OK]    asim. ataque blake2    modo ASIMÉTRICO -> ALTERADO
[OK]    asim. ataque sha512    modo ASIMÉTRICO -> ERROR_SHA512
[OK]    asim. ataque sha384    modo ASIMÉTRICO -> VULNERADO
[OK]    hibr. ataque blake2    modo SIMÉTRICO -> ALTERADO
[OK]    hibr. ataque sha512    modo SIMÉTRICO -> ERROR_SHA512
[OK]    hibr. ataque sha384    modo SIMÉTRICO -> VULNERADO
[OK]    documento_limite.bin recibido idéntico al original
[OK]    documento_excede.bin recibido idéntico al original
[OK]    documento_grande.bin recibido idéntico al original
[OK]    forzar modo asimétrico con contenido largo se rechaza
[OK]    no quedan paquetes cifrados en disco
```

También se verificó manualmente lo siguiente:

- Un documento binario llegó idéntico (`cmp`).
- El modo sin red (`--llave-publica` / `procesar`) funciona.
- Una frase de paso incorrecta impide cargar la llave privada.
- Los permisos quedan en 0600 para la llave privada y 0700 para su
  directorio.
