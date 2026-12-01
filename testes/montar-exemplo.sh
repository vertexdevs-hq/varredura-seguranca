#!/usr/bin/env bash
# Monta um app de EXEMPLO (Lovable/React + Supabase + Vercel) com falhas plantadas, num diretório
# novo. As "chaves" são falsas e geradas na hora (não ficam no repositório do harness).
# Uso: testes/montar-exemplo.sh <destino>
set -euo pipefail
DEST="${1:?uso: montar-exemplo.sh <destino>}"
mkdir -p "$DEST"/{src/components,src/lib,supabase/functions/{webhook-pagamento,admin-acao,minha-conta},.claude}
cd "$DEST"

b64() { printf '%s' "$1" | base64 | tr -d '=\n' | tr '/+' '_-'; }
JWT_SR="$(b64 '{"alg":"HS256","typ":"JWT"}').$(b64 '{"iss":"supabase","ref":"exemploexemploexempl","role":"service_role","iat":1700000000,"exp":2000000000}').$(head -c 32 /dev/urandom | base64 | tr -d '=\n/+' | cut -c1-43)"
FAKE_OAI="sk-proj-$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-48)"

cat > package.json <<'EOF'
{ "name": "app-exemplo", "private": true, "version": "0.0.1",
  "dependencies": { "react": "18.2.0", "react-dom": "18.2.0", "axios": "0.21.1", "lodash": "4.17.15" } }
EOF
cat > package-lock.json <<'EOF'
{ "name": "app-exemplo", "version": "0.0.1", "lockfileVersion": 3, "requires": true,
  "packages": {
    "": { "name": "app-exemplo", "version": "0.0.1", "dependencies": { "axios": "0.21.1", "lodash": "4.17.15" } },
    "node_modules/axios": { "version": "0.21.1", "resolved": "https://registry.npmjs.org/axios/-/axios-0.21.1.tgz" },
    "node_modules/lodash": { "version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz" }
  } }
EOF
cat > .env <<EOF
VITE_SUPABASE_URL=https://exemploexemploexempl.supabase.co
VITE_OPENAI_API_KEY=$FAKE_OAI
SUPABASE_SERVICE_ROLE_KEY=$JWT_SR
EOF
cat > vercel.json <<'EOF'
{ "rewrites": [{ "source": "/(.*)", "destination": "/" }] }
EOF
cat > src/lib/supabase.ts <<EOF
import { createClient } from '@supabase/supabase-js';
// "temporário" para a tela de admin funcionar
const SERVICE_ROLE = '$JWT_SR';
export const supabaseAdmin = createClient(import.meta.env.VITE_SUPABASE_URL, SERVICE_ROLE);
EOF
cat > src/components/Comentario.tsx <<'EOF'
export function Comentario({ html }: { html: string }) {
  return <div className="comentario" dangerouslySetInnerHTML={{ __html: html }} />;
}
EOF
cat > src/components/Busca.tsx <<'EOF'
import { supabase } from '../lib/client';
export async function buscar(termo: string) {
  return supabase.from('leads').select('*').or(`nome.ilike.%${termo}%,email.ilike.%${termo}%`);
}
export function voltar() {
  const params = new URLSearchParams(window.location.search);
  window.location.href = params.get('redirect') || '/';
}
export function Menu({ user }: any) {
  return user.role === 'admin' ? <a href="/admin">Admin</a> : null;
}
EOF
cat > supabase/config.toml <<'EOF'
project_id = "exemplo"
[functions.webhook-pagamento]
verify_jwt = false
[functions.admin-acao]
verify_jwt = false
[functions.minha-conta]
verify_jwt = true
EOF
cat > supabase/functions/webhook-pagamento/index.ts <<'EOF'
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.39.0';
Deno.serve(async (req) => {
  const evento = await req.json();
  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  if (evento.type === 'payment.approved') {
    await sb.from('payments').update({ status: 'pago' }).eq('id', evento.data.id);
  }
  return new Response('ok', { headers: { 'Access-Control-Allow-Origin': '*' } });
});
EOF
cat > supabase/functions/admin-acao/index.ts <<'EOF'
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.39.0';
Deno.serve(async (req) => {
  const body = await req.json();
  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  await sb.from('profiles').update({ is_admin: true }).eq('id', body.user_id);
  return new Response('feito');
});
EOF
cat > supabase/functions/minha-conta/index.ts <<'EOF'
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.39.0';
Deno.serve(async (req) => {
  const token = req.headers.get('Authorization')!.replace('Bearer ', '');
  const claims = JSON.parse(atob(token.split('.')[1]));
  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { data } = await sb.from('profiles').select('*').eq('id', claims.sub).single();
  return Response.json(data);
});
EOF
cat > .mcp.json <<EOF
{ "mcpServers": { "openai": { "command": "npx", "args": ["-y", "mcp-openai"], "env": { "OPENAI_API_KEY": "$FAKE_OAI" } } } }
EOF
git init -q -b main && git add -A && git -c user.email=exemplo@exemplo.test -c user.name=exemplo commit -qm "app de exemplo com falhas plantadas"
echo "app de exemplo pronto em $DEST"
