#!/usr/bin/env bash
# Teste ponta a ponta: descompacta o zip num HOME limpo, instala, sobe o banco de exemplo num Postgres
# local (emulando o esqueleto do Supabase), monta o app de exemplo e roda a varredura.
# Confere se cada falha plantada foi achada e se a tabela correta (notes) NÃO virou achado.
# Uso: testes/e2e.sh <postgres-url-admin>   ex.: postgresql://postgres@127.0.0.1:54329/postgres
set -euo pipefail
RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADMIN="${1:?uso: e2e.sh <postgres-url-admin>}"
TMP="$(mktemp -d)"; export HOME="$TMP/home"; mkdir -p "$HOME"
echo "== HOME limpo: $HOME"

"$RAIZ/empacotar.sh" >/dev/null
ZIP="$(ls "$RAIZ"/dist/varredura-seguranca-*.zip | tail -1)"
python3 -c "import zipfile,sys,os
z=zipfile.ZipFile(sys.argv[1])
for i in z.infolist():
    p=z.extract(i, sys.argv[2]); m=i.external_attr>>16
    if m & 0o170000 == 0o120000: t=open(p).read(); os.remove(p); os.symlink(t,p)
    elif m: os.chmod(p, m & 0o777)" "$ZIP" "$TMP/pacote"
(cd "$TMP/pacote/varredura-seguranca" && ./install.sh) | sed 's/^/   /'

for f in commands/varredura-seguranca.md agents/seg-orquestrador.md agents/seg-cacador-exploits.md \
         agents/seg-revisor-front-web.md agents/seg-verificador-falso-positivo.md skills/varredura-seguranca/SKILL.md \
         skills/seg-rls-isolamento/SKILL.md skills/supabase-postgres-best-practices/SKILL.md varredura-seguranca/bin/varredura; do
  [ -e "$HOME/.claude/$f" ] || { echo "FALTOU instalar $f"; exit 1; }
done
echo "== instalação ok"

DB="varredura_e2e_$$"
psql "$ADMIN" -qc "create database $DB" >/dev/null
URL="${ADMIN%/*}/$DB"
psql "$URL" -q -v ON_ERROR_STOP=1 -f "$RAIZ/testes/supabase-base.sql" 2>/dev/null
psql "$URL" -q -v ON_ERROR_STOP=1 -f "$HOME/.claude/varredura-seguranca/exemplo/app-vulneravel.sql"
echo "== banco de exemplo: $DB"

"$RAIZ/testes/montar-exemplo.sh" "$TMP/app" >/dev/null
cd "$TMP/app"
cat > .varredura.env <<EOF
DATABASE_URL=$URL
EOF
"$HOME/.local/bin/varredura" doctor | sed 's/^/   /'
"$HOME/.local/bin/varredura" run 2>/dev/null | sed 's/^/   /'

REL="$(ls relatorios-seguranca/*-*-*.json | head -1)"
python3 - "$REL" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
checks = {(a['check'], a['objeto'].split(' :: ')[0]) for a in d['achados']}
tem = lambda c, o='': any(x == c and (o in y) for x, y in checks)
esperado = [
  ('tabela_sem_rls', 'public.payments'), ('anon_le_dados', 'public.payments'), ('coluna_sensivel', 'public.payments.cpf'),
  ('policy_true_anon', 'public.integrations'), ('escalada_coluna_poder', 'public.profiles.is_admin'),
  ('escalada_tabela_papeis', 'public.members'), ('vazamento_entre_tenants', 'public.leads'),
  ('tenant_nao_filtrado', 'public.leads'), ('policy_user_metadata', 'public.admin_logs'),
  ('view_fura_rls', 'public.leads_resumo'), ('sql_dinamico_exposto', 'exec_sql'),
  ('security_definer_exposta', 'email_do_usuario'), ('bucket_publico', 'documentos'),
  ('storage_policy_frouxa', 'storage.objects'), ('realtime_exposto', 'public.payments'),
  ('edge_aberta', 'admin-acao'), ('edge_aberta', 'webhook-pagamento'), ('edge_idor', 'admin-acao'),
  ('claims_sem_verificar', 'minha-conta'), ('segredo_no_repo', 'src/lib/supabase.ts'),
  ('segredo_em_variavel_publica', '.env'), ('env_versionado', '.env'), ('chave_privilegiada_no_cliente', 'src/lib/supabase.ts'),
  ('xss_dangerously', 'Comentario.tsx'), ('postgrest_injecao_filtro', 'Busca.tsx'), ('redirect_aberto', 'Busca.tsx'),
  ('vercel_sem_csp', 'vercel.json'), ('mcp_credencial_literal', '.mcp.json'),
]
falhas = [e for e in esperado if not tem(*e)]
falso = [a for a in d['achados'] if 'public.notes' in a['objeto'] and a['severidade'] in ('critica', 'alta', 'media')]
sem_exploit = [a['id'] for a in d['achados'] if a['severidade'] in ('critica','alta') and (a['exploit'] in ('', '-') or a['correcao'] in ('', '-'))]
print(f"   achados: {d['contagem']}")
print(f"   falhas plantadas achadas: {len(esperado) - len(falhas)}/{len(esperado)}")
for f in falhas: print('   FALTOU:', f)
for f in falso: print('   FALSO POSITIVO na tabela correta:', f['check'], f['objeto'])
for i in sem_exploit: print('   SEM exploit/correção:', i)
sys.exit(1 if (falhas or falso or sem_exploit) else 0)
PY
OK=$?
test -s "relatorios-seguranca/$(date +%F).md" && grep -q "Exploit reproduzível" "relatorios-seguranca/$(date +%F).md"
echo "== relatório: $TMP/app/relatorios-seguranca/$(date +%F).md"
psql "$ADMIN" -qc "drop database $DB" >/dev/null
[ "$OK" = 0 ] && echo "== E2E PASSOU" || { echo "== E2E FALHOU"; exit 1; }
