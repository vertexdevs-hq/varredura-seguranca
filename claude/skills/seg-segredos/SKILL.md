---
name: seg-segredos
description: Higiene de segredos em apps Lovable/Vite/Next + Supabase - o que é público e o que é segredo, chave no código, no .env versionado, no histórico do git e no JavaScript publicado, variáveis VITE_/NEXT_PUBLIC_ com segredo, service_role no front, credencial no .mcp.json, e o roteiro de rotação. Use quando pedirem "vazou alguma chave?", "service_role exposta?", "audita os segredos", "o que pode ir no front?".
---

# Segredos

## Público × segredo

| Nome | Classe | Onde pode morar |
|---|---|---|
| `SUPABASE_URL`, anon/publishable key (`sb_publishable_…` ou JWT com `role: anon`) | público | front ok |
| `SUPABASE_SERVICE_ROLE_KEY`, `sb_secret_…`, JWT com `role: service_role` | **segredo mestre** | só edge function / servidor |
| `SUPABASE_JWT_SECRET`, `DATABASE_URL` com senha | segredo | só servidor |
| Chaves de IA (OpenAI `sk-`, Anthropic `sk-ant-`, ElevenLabs…) | segredo | só edge function (proxy) |
| Stripe `sk_live_`/`rk_live_`, `whsec_`; Mercado Pago `APP_USR-`; Asaas `$aact_` | segredo | só edge function |
| Stripe `pk_live_` | público | front ok |
| Qualquer `VITE_*`, `NEXT_PUBLIC_*`, `REACT_APP_*`, `EXPO_PUBLIC_*` | **vai para o navegador** | nunca segredo |

Lovable: o build lê o `.env` do repositório; deixe nele só as `VITE_` públicas. Segredos vão em
**Supabase > Edge Functions > Secrets** (`supabase secrets set NOME=valor`) ou no Vault (`vault.create_secret`).

## Onde procurar (a varredura faz; para conferir na mão)

```bash
git grep -nE "service_role|sb_secret_|sk_live_|sk-ant-|sk-proj-|whsec_|BEGIN .*PRIVATE KEY" -- . ':!*.lock'
git grep -nE "(VITE|NEXT_PUBLIC)_[A-Z_]*(SECRET|SERVICE|PRIVATE|OPENAI|ANTHROPIC|TOKEN|PASSWORD)"
gitleaks git --redact .                     # histórico inteiro
curl -s "$APP_URL" | grep -oE 'assets/[^"]+\.js' | sort -u   # e varrer cada JS publicado
```

JWT achado: `echo '<jwt>' | cut -d. -f2 | base64 -d 2>/dev/null` e olhar `role`. Nunca cole o valor em chat, issue ou relatório.

## Vazou: roteiro

1. **Rotacione primeiro** no painel do provedor (Supabase: Settings > API Keys; para a service role legada,
   migre para as chaves novas `sb_secret_` e desative a antiga). Apagar do código não invalida a chave.
2. Atualize o valor nos Secrets das edge functions / Vercel (variável de ambiente sem prefixo público).
3. Tire o uso do front: a operação privilegiada vira uma edge function que valida o usuário.
4. Se o repo é ou foi público, limpe o histórico (`git filter-repo --replace-text`) combinado com o time.
5. Confira logs do provedor pelo período exposto (uso anômalo, gasto de IA, leitura em massa).
6. Rode `varredura run --so segredos` de novo: o achado deve sumir do relatório e aparecer como resolvido.
