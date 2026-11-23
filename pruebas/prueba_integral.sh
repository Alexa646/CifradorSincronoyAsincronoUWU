#!/usr/bin/env bash
# Prueba integral en una sola máquina: envíos válidos y ataques simulados en
# los dos modos (asimétrico para contenido corto, híbrido para contenido largo).
# Usa llaves temporales en un directorio aislado; no toca las llaves reales.
set -u
RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'kill %1 2>/dev/null; rm -rf "$TMP"' EXIT
cp -r "$RAIZ/scomm" "$RAIZ/emisor.py" "$RAIZ/receptor.py" "$TMP/"
cd "$TMP"
export SCOMM_FRASE="frase-temporal-$RANDOM-$RANDOM"
PUERTO=5199
python3 receptor.py generar-llaves >/dev/null

CORTO="Mensaje corto de prueba"                                  # 23 bytes  -> asimétrico
LARGO="$(printf 'Frase %03d de un mensaje largo de prueba. ' $(seq 1 20))"   # ~800 bytes -> híbrido
head -c 4096 /dev/urandom > documento_grande.bin                # híbrido
head -c 318  /dev/urandom > documento_limite.bin                # justo la capacidad de RSA-3072 -> asimétrico
head -c 319  /dev/urandom > documento_excede.bin                # 1 byte más -> híbrido

fallos=0
# caso | modo esperado | estado esperado | argumentos del emisor
casos=(
  "texto corto|ASIMÉTRICO|LISTO|--mensaje|$CORTO"
  "texto largo|SIMÉTRICO|LISTO|--mensaje|$LARGO"
  "archivo 318 B|ASIMÉTRICO|LISTO|--archivo|documento_limite.bin"
  "archivo 319 B|SIMÉTRICO|LISTO|--archivo|documento_excede.bin"
  "archivo 4 KiB|SIMÉTRICO|LISTO|--archivo|documento_grande.bin"
  "asim. ataque blake2|ASIMÉTRICO|ALTERADO|--mensaje|$CORTO|blake2"
  "asim. ataque sha512|ASIMÉTRICO|ERROR_SHA512|--mensaje|$CORTO|sha512"
  "asim. ataque sha384|ASIMÉTRICO|VULNERADO|--mensaje|$CORTO|sha384"
  "hibr. ataque blake2|SIMÉTRICO|ALTERADO|--mensaje|$LARGO|blake2"
  "hibr. ataque sha512|SIMÉTRICO|ERROR_SHA512|--mensaje|$LARGO|sha512"
  "hibr. ataque sha384|SIMÉTRICO|VULNERADO|--mensaje|$LARGO|sha384"
)
for c in "${casos[@]}"; do
  IFS='|' read -r nombre modo estado opcion valor ataque <<<"$c"
  extra=("$opcion" "$valor"); [ -n "${ataque:-}" ] && extra+=(--simular-ataque "$ataque")
  python3 receptor.py escuchar --una-vez --puerto $PUERTO > receptor.log 2>&1 &
  for _ in $(seq 100); do ss -ltn 2>/dev/null | grep -q ":$PUERTO " && break; sleep 0.1; done
  salida=$(python3 emisor.py --ip 127.0.0.1 --puerto $PUERTO --confiar "${extra[@]}" 2>&1)
  wait
  if grep -q "modo $modo" <<<"$salida" && grep -q "Receptor: $estado " <<<"$salida"; then
    printf '[OK]    %-22s modo %-10s -> %s\n' "$nombre" "$modo" "$estado"
  else
    echo "[FALLO] $nombre (se esperaba modo $modo y $estado)"; echo "$salida" | tail -4; fallos=$((fallos+1))
  fi
  ataque=""
done

for f in documento_limite.bin documento_excede.bin documento_grande.bin; do
  cmp -s "$f" "datos_receptor/recibidos/archivos/$f" \
    && echo "[OK]    $f recibido idéntico al original" || { echo "[FALLO] $f distinto"; fallos=$((fallos+1)); }
done

if python3 emisor.py --llave-publica datos_receptor/llaves/receptor_publica.pem --archivo documento_grande.bin \
     --modo asimetrico --guardar x.scomm >/dev/null 2>&1; then
  echo "[FALLO] se permitió forzar modo asimétrico con 4 KiB"; fallos=$((fallos+1))
else
  echo "[OK]    forzar modo asimétrico con contenido largo se rechaza"
fi

restos=$(find datos_receptor/entrantes -type f 2>/dev/null | wc -l)
[ "$restos" -eq 0 ] && echo "[OK]    no quedan paquetes cifrados en disco" || { echo "[FALLO] quedan $restos paquetes"; fallos=$((fallos+1)); }
echo; [ $fallos -eq 0 ] && echo "TODAS LAS PRUEBAS PASARON" || echo "$fallos PRUEBA(S) FALLARON"
exit $fallos
