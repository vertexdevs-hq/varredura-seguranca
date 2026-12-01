---
name: seg-edge-webhooks
description: Segurança das Supabase Edge Functions e webhooks - verify_jwt, leitura e validação das claims do JWT, IDOR com service role, verificação HMAC de webhooks (Stripe, Asaas, Mercado Pago, Pagar.me, WhatsApp/Meta, genérico), proteção contra replay, CORS e SSRF. Use ao escrever ou revisar edge function, quando pedirem "essa função está aberta?", "webhook precisa de assinatura?", "como validar o JWT na edge function", "CORS da função".
---

# Edge functions e webhooks

## Regra de bolso

| Tipo de função | verify_jwt | Dentro do código |
|---|---|---|
| Chamada pelo app logado | `true` | `getClaims(token)`/`getUser(token)` e usar o `sub` dele. Nunca `user_id` do corpo. |
| Webhook de terceiro | `false` | Verificar HMAC do corpo cru + janela de tempo (replay) ANTES de qualquer coisa. |
| Cron / chamada interna | `false` | Segredo próprio em header comparado em tempo constante, ou só via `pg_net` com service role. |

`verify_jwt = false` sem nenhuma das três defesas = qualquer pessoa executa a função.

## Validar o usuário (Deno)

```ts
import { createClient } from 'npm:@supabase/supabase-js@2';
const token = req.headers.get('Authorization')?.replace('Bearer ', '') ?? '';
const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, {
  global: { headers: { Authorization: `Bearer ${token}` } },
});
const { data, error } = await sb.auth.getClaims(token);   // valida a assinatura
if (error || !data?.claims?.sub) return new Response('não autorizado', { status: 401 });
const userId = data.claims.sub;
// para ler/gravar COMO o usuário, use esse cliente (respeita RLS). Service role só para o mínimo,
// e sempre depois de conferir que userId pertence à org do recurso.
```

Errado: `JSON.parse(atob(token.split('.')[1]))` (lê claims sem conferir assinatura; um token forjado passa).

## HMAC de webhook

Genérico (SHA-256 hex no header):

```ts
const corpo = await req.text();                         // corpo CRU, antes de req.json()
const assinatura = req.headers.get('x-signature') ?? '';
const ts = Number(req.headers.get('x-timestamp') ?? 0);
if (Math.abs(Date.now() / 1000 - ts) > 300) return new Response('expirado', { status: 401 });
const chave = await crypto.subtle.importKey('raw', new TextEncoder().encode(Deno.env.get('WEBHOOK_SECRET')!),
  { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
const bytes = new Uint8Array(assinatura.match(/.{2}/g)?.map((h) => parseInt(h, 16)) ?? []);
const ok = await crypto.subtle.verify('HMAC', chave, bytes, new TextEncoder().encode(`${ts}.${corpo}`));
if (!ok) return new Response('assinatura inválida', { status: 401 });
const evento = JSON.parse(corpo);
```

Por provedor:
- **Stripe**: `await stripe.webhooks.constructEventAsync(corpo, req.headers.get('stripe-signature')!, segredo)` (usa `SubtleCryptoProvider` no Deno).
- **Meta/WhatsApp Cloud**: `x-hub-signature-256` = `sha256=` + HMAC-SHA256(corpo, app secret).
- **Mercado Pago**: header `x-signature` (`ts=…,v1=…`), manifesto `id:<data.id>;request-id:<x-request-id>;ts:<ts>;`.
- **Asaas / provedores sem HMAC**: token de acesso no header (`asaas-access-token`) comparado em tempo constante
  + reconsultar o recurso na API do provedor antes de agir (não confie no corpo).
- **Svix (Resend, Clerk)**: `new Webhook(segredo).verify(corpo, headers)`.

Idempotência: grave o `event.id` numa tabela com índice único e ignore repetidos.

## CORS

```ts
const permitidas = ['https://seuapp.com', 'https://www.seuapp.com'];
const origem = req.headers.get('origin') ?? '';
const cors = { 'Access-Control-Allow-Origin': permitidas.includes(origem) ? origem : permitidas[0],
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type', Vary: 'Origin' };
```

`*` só é aceitável em função pública sem credencial e sem dado sensível. Nunca `*` (ou origem refletida) com
`Access-Control-Allow-Credentials: true`.

## SSRF

Função que faz `fetch` de URL vinda do corpo: aceite só hosts de lista fixa, só `https:`, e recuse IP privado
(`10.`, `172.16-31.`, `192.168.`, `127.`, `169.254.`, `::1`).

## Prova (sem efeito colateral)

```bash
curl -si -X OPTIONS "$SUPABASE_URL/functions/v1/<f>" -H "Origin: https://site-atacante.example" -H "Access-Control-Request-Method: POST"
curl -si "$SUPABASE_URL/functions/v1/<f>"     # GET sem token: 401 esperado quando verify_jwt = true
```
Não faça POST em função que escreve, em produção.
