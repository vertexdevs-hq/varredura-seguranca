#!/usr/bin/env bash
# Gera dist/varredura-seguranca-<versão>.zip só com o que o cliente precisa (sem testes nem .git).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
V="$(cat VERSION)"; NOME="varredura-seguranca"
TMP="$(mktemp -d)"; mkdir -p "$TMP/$NOME" dist
cp -R README.md NOTICE.md LICENSE VERSION install.sh uninstall.sh .varredura.env.example claude scanner rotina exemplo "$TMP/$NOME/"
find "$TMP/$NOME" -name '.DS_Store' -delete
rm -f "dist/$NOME-$V.zip"
SAIDA="$PWD/dist/$NOME-$V.zip"
if command -v zip >/dev/null; then (cd "$TMP" && zip -qr -X "$SAIDA" "$NOME")
else python3 - "$TMP" "$NOME" "$SAIDA" <<'PY'
import os, sys, zipfile
base, nome, saida = sys.argv[1:]
with zipfile.ZipFile(saida, 'w', zipfile.ZIP_DEFLATED) as z:
    for raiz, dirs, arqs in os.walk(os.path.join(base, nome)):
        dirs.sort()
        for a in sorted(arqs):
            p = os.path.join(raiz, a); rel = os.path.relpath(p, base)
            if os.path.islink(p):
                i = zipfile.ZipInfo(rel); i.external_attr = (0o120777 << 16); z.writestr(i, os.readlink(p)); continue
            i = zipfile.ZipInfo.from_file(p, rel); i.compress_type = zipfile.ZIP_DEFLATED
            with open(p, 'rb') as f: z.writestr(i, f.read())
PY
fi
rm -rf "$TMP"
echo "dist/$NOME-$V.zip ($(du -h "dist/$NOME-$V.zip" | cut -f1))"
