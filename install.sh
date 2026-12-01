#!/usr/bin/env bash
# Instala a varredura-seguranca no Claude Code.
#   ./install.sh                     instala para o usuário (~/.claude), vale em todos os projetos
#   ./install.sh --projeto [DIR]     instala só no projeto DIR (padrão: pasta atual), em DIR/.claude
#   ./install.sh --agendar HH:MM --projeto DIR   também agenda a rotina diária desse projeto
#   ./install.sh --forcar            sobrescreve skills/agentes de mesmo nome já existentes
set -euo pipefail
ORIGEM="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ALVO="$HOME/.claude"; PROJETO=""; AGENDAR=""; FORCAR=0
while [ $# -gt 0 ]; do
  case "$1" in
    --projeto) PROJETO="${2:-$PWD}"; if [ -n "${2:-}" ] && [ "${2#--}" = "$2" ]; then shift; fi ;;
    --agendar) AGENDAR="$2"; shift ;;
    --forcar) FORCAR=1 ;;
    -h|--help) sed -n 2,7p "$0"; exit 0 ;;
    *) echo "opção desconhecida: $1"; exit 1 ;;
  esac; shift
done
[ -n "$PROJETO" ] && { PROJETO="$(cd "$PROJETO" && pwd)"; ALVO="$PROJETO/.claude"; }

ok()  { printf '  \033[32m✔\033[0m %s\n' "$*"; }
avs() { printf '  \033[33m!\033[0m %s\n' "$*"; }

echo "varredura-seguranca $(cat "$ORIGEM/VERSION") → $ALVO"
command -v node >/dev/null || { echo "Precisa do Node.js 18+ (https://nodejs.org)."; exit 1; }
NODE_MAJ="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJ" -ge 18 ] || { echo "Node $NODE_MAJ é antigo; precisa do 18+."; exit 1; }
ok "node $(node -v)"

mkdir -p "$ALVO"/{commands,agents,skills}
DEST="$ALVO/varredura-seguranca"
rm -rf "$DEST.novo"; mkdir -p "$DEST.novo"
cp -R "$ORIGEM/scanner/bin" "$ORIGEM/scanner/src" "$ORIGEM/scanner/sql" "$DEST.novo/"
cp "$ORIGEM/VERSION" "$ORIGEM/.varredura.env.example" "$DEST.novo/"
[ -d "$ORIGEM/exemplo" ] && cp -R "$ORIGEM/exemplo" "$DEST.novo/"
[ -d "$ORIGEM/rotina" ] && cp -R "$ORIGEM/rotina" "$DEST.novo/"
mkdir -p "$DEST.novo/scanner" && mv "$DEST.novo/bin" "$DEST.novo/src" "$DEST.novo/sql" "$DEST.novo/scanner/"
mkdir -p "$DEST.novo/bin"; ln -s ../scanner/bin/varredura "$DEST.novo/bin/varredura"
rm -rf "$DEST"; mv "$DEST.novo" "$DEST"
chmod +x "$DEST/scanner/bin/varredura"
ok "CLI em $DEST/bin/varredura"

cp "$ORIGEM"/claude/commands/*.md "$ALVO/commands/"; ok "comando /varredura-seguranca"
for a in "$ORIGEM"/claude/agents/*.md; do cp "$a" "$ALVO/agents/"; done; ok "agentes: $(ls "$ORIGEM"/claude/agents | sed 's/\.md$//' | tr '\n' ' ')"
for s in "$ORIGEM"/claude/skills/*/; do
  n="$(basename "$s")"
  if [ -d "$ALVO/skills/$n" ] && [ "$FORCAR" = 0 ] && [ "${n#seg-}" = "$n" ] && [ "$n" != "varredura-seguranca" ]; then
    avs "skill $n já existe; mantida (use --forcar para trocar)"; continue
  fi
  rm -rf "$ALVO/skills/$n"; cp -R "$s" "$ALVO/skills/$n"
done
ok "skills: $(ls "$ORIGEM"/claude/skills | tr '\n' ' ')"

if [ -z "$PROJETO" ]; then
  mkdir -p "$HOME/.local/bin"
  ln -sf "$DEST/bin/varredura" "$HOME/.local/bin/varredura"
  case ":$PATH:" in *":$HOME/.local/bin:"*) ok "comando 'varredura' no PATH" ;;
    *) avs "adicione ~/.local/bin ao PATH para usar 'varredura' direto (ou use $DEST/bin/varredura)";; esac
fi

command -v psql >/dev/null && ok "psql encontrado" || avs "psql não encontrado: use SUPABASE_ACCESS_TOKEN (Management API) ou instale o cliente Postgres"
command -v gitleaks >/dev/null && ok "gitleaks encontrado (histórico do git)" || avs "gitleaks não encontrado: o histórico do git não será varrido (opcional: https://github.com/gitleaks/gitleaks)"

if [ -n "$PROJETO" ]; then
  [ -f "$PROJETO/.varredura.env" ] || cp "$ORIGEM/.varredura.env.example" "$PROJETO/.varredura.env"
  for linha in ".varredura.env" "relatorios-seguranca/"; do
    grep -qxF "$linha" "$PROJETO/.gitignore" 2>/dev/null || echo "$linha" >> "$PROJETO/.gitignore"
  done
  ok "$PROJETO/.varredura.env criado (preencha) e .gitignore atualizado"
  if [ -n "$AGENDAR" ]; then "$DEST/bin/varredura" agendar "$AGENDAR" --raiz "$PROJETO" --com-claude; fi
fi

cat <<FIM

Pronto. Próximos passos, dentro da pasta do seu projeto:
  1. preencha .varredura.env   (modelo: $DEST/.varredura.env.example)
  2. no Claude Code:  /varredura-seguranca           (varredura + análise dos agentes)
     ou no terminal:  varredura run                   (relatório em relatorios-seguranca/)
  3. rotina diária:   varredura agendar 07:00 --com-claude
FIM
