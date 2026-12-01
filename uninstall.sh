#!/usr/bin/env bash
# Remove a varredura-seguranca do Claude Code (usuário ou --projeto DIR). Relatórios ficam.
set -euo pipefail
ALVO="$HOME/.claude"
[ "${1:-}" = "--projeto" ] && ALVO="$(cd "${2:-$PWD}" && pwd)/.claude"
rm -rf "$ALVO/varredura-seguranca" "$ALVO/commands/varredura-seguranca.md"
rm -f "$ALVO"/agents/seg-{orquestrador,cacador-exploits,revisor-front-web,verificador-falso-positivo}.md
rm -rf "$ALVO"/skills/{varredura-seguranca,seg-rls-isolamento,seg-edge-webhooks,seg-segredos,seg-web-owasp-react}
[ "$ALVO" = "$HOME/.claude" ] && rm -f "$HOME/.local/bin/varredura"
command -v crontab >/dev/null && (crontab -l 2>/dev/null | grep -v '# varredura-seguranca:' | crontab -) || true
echo "varredura-seguranca removida de $ALVO (a skill supabase-postgres-best-practices foi mantida)."
