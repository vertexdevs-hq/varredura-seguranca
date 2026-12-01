---
name: seg-web-owasp-react
description: OWASP Top 10 aplicado a front React (Vite/Lovable/Next) com Supabase e deploy na Vercel - XSS (dangerouslySetInnerHTML, markdown, href), injeção em filtro PostgREST, redirect aberto, postMessage, gate de permissão só no front, headers de segurança e CSP no vercel.json, CVEs de dependências. Use quando pedirem "checa OWASP", "headers e CSP", "XSS no React", "tem CVE nas deps?", "configura headers na Vercel".
---

# OWASP no front React + Vercel

Num app Supabase o navegador fala direto com o banco e a sessão fica no `localStorage`. Por isso:
**XSS = roubo de conta** (o script lê a sessão e chama a API como a vítima) e **permissão só no React não
protege nada** (o atacante chama a API direto). A fronteira real é o RLS (skill `seg-rls-isolamento`).

## Checklist (A01–A10, o que importa aqui)

- **A01 Controle de acesso**: toda tela de admin tem a mesma regra no RLS/edge function. Redirect só para
  caminho interno (`destino.startsWith('/') && !destino.startsWith('//')`). `postMessage` confere `event.origin`.
- **A02 Criptografia**: HTTPS + HSTS; nada de `Math.random()` para token (use `crypto.randomUUID()`); nenhum
  segredo no bundle (skill `seg-segredos`).
- **A03 Injeção/XSS**: `dangerouslySetInnerHTML` só com `DOMPurify.sanitize`; markdown sem `rehype-raw` (ou com
  `rehype-sanitize`); `href` dinâmico só `http(s):`; nunca `.or(\`col.eq.${entrada}\`)` (use `.eq()`, `.ilike()`).
- **A04 Design**: valor/preço/créditos recalculados no servidor; tenant vindo do JWT, não do formulário.
- **A05 Configuração**: headers abaixo; CORS das funções com lista de origens; signup fechado se o produto é
  por convite; redirect de Auth sem curinga.
- **A06 Componentes vulneráveis**: `npm audit --omit=dev`; lockfile versionado; atualizar o que tem correção.
- **A07 Autenticação**: confirmação de e-mail, senha ≥ 8 com proteção de senha vazada, captcha no cadastro, MFA para admin.
- **A08 Integridade**: webhooks com HMAC (skill `seg-edge-webhooks`); MCP/CLI com versão fixa.
- **A09 Logs**: sem `console.log` de token/sessão; alerta para leitura em massa / erros 401 em série.
- **A10 SSRF**: edge function não faz `fetch` de URL arbitrária vinda do usuário.

## Headers na Vercel (`vercel.json`)

```json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Content-Security-Policy", "value": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https:; connect-src 'self' https://<ref>.supabase.co wss://<ref>.supabase.co; frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'" },
        { "key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
      ]
    }
  ]
}
```

Publique a CSP primeiro como `Content-Security-Policy-Report-Only`, abra o app, veja o console, acrescente as
origens que faltam (analytics, Stripe.js `https://js.stripe.com`, etc.) e só então troque para a versão que bloqueia.
Lovable hospedando (sem Vercel): o domínio do Lovable não aceita headers próprios; para CSP de verdade, publique
na Vercel/Cloudflare ou use `<meta http-equiv="Content-Security-Policy">` (sem `frame-ancestors`).

Conferir: `curl -sI https://seuapp.com | grep -iE "content-security|strict-transport|x-frame|referrer|permissions|nosniff"`.
