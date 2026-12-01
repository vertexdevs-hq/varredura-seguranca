// Web: headers de segurança e CSP do site no ar (Vercel), vercel.json, e prova externa
// pela API REST do Supabase com a anon key (só GET, 1 linha, nada é alterado).
import { join } from 'node:path';
import { lerTexto, buscar, log } from '../util.mjs';

function analisarCsp(csp) {
  const out = [];
  const dir = {};
  for (const parte of csp.split(';')) {
    const [nome, ...vals] = parte.trim().split(/\s+/);
    if (nome) dir[nome.toLowerCase()] = vals;
  }
  const script = dir['script-src'] || dir['default-src'] || [];
  if (script.includes("'unsafe-inline'") && !script.some((v) => v.startsWith("'nonce-") || v.startsWith("'sha"))) out.push(['media', "script-src permite 'unsafe-inline': a CSP não segura XSS."]);
  if (script.includes("'unsafe-eval'")) out.push(['baixa', "script-src permite 'unsafe-eval'."]);
  if (script.some((v) => v === '*' || v === 'https:' || v === 'http:' || v === 'data:')) out.push(['media', `script-src aceita origem ampla (${script.filter((v) => ['*', 'https:', 'http:', 'data:'].includes(v)).join(' ')}): qualquer script externo roda.`]);
  if (!dir['object-src'] && !(dir['default-src'] || []).includes("'none'")) out.push(['baixa', "Falta object-src 'none'."]);
  if (!dir['base-uri']) out.push(['baixa', "Falta base-uri 'self' (sequestro de <base>)."]);
  if (!dir['frame-ancestors']) out.push(['info', 'Sem frame-ancestors na CSP (conferir X-Frame-Options).']);
  return { out, dir };
}

export async function checarWeb(cfg, contexto = {}) {
  const achados = [];
  const add = (check, severidade, objeto, detalhe, extra = {}) => achados.push({ check, categoria: 'web', severidade, objeto, detalhe, ...extra });

  // vercel.json: headers declarados no repo
  const vj = lerTexto(join(cfg.raiz, 'vercel.json'));
  if (vj) {
    try {
      const j = JSON.parse(vj);
      const nomes = JSON.stringify(j.headers || []).toLowerCase();
      if (!nomes.includes('content-security-policy')) add('vercel_sem_csp', 'baixa', 'vercel.json', 'vercel.json não declara Content-Security-Policy.');
      if (!nomes.includes('x-frame-options') && !nomes.includes('frame-ancestors')) add('vercel_sem_antiframe', 'baixa', 'vercel.json', 'vercel.json não declara X-Frame-Options nem frame-ancestors.');
    } catch { add('vercel_json_invalido', 'info', 'vercel.json', 'vercel.json não é JSON válido.'); }
  }

  if (cfg.rede && cfg.appUrl) {
    log('web: headers do site publicado');
    try {
      const r = await buscar(cfg.appUrl, { redirect: 'follow' });
      const h = (k) => r.headers.get(k);
      const alvo = new URL(cfg.appUrl).host;
      if (cfg.appUrl.startsWith('https')) {
        const hsts = h('strict-transport-security');
        if (!hsts) add('sem_hsts', 'media', alvo, 'Sem Strict-Transport-Security: o primeiro acesso pode ser rebaixado para HTTP.');
        else { const ma = Number((hsts.match(/max-age=(\d+)/) || [])[1] || 0); if (ma < 15552000) add('hsts_curto', 'baixa', alvo, `HSTS max-age=${ma} (recomendado ≥ 15552000).`); }
      }
      const csp = h('content-security-policy');
      if (!csp) add('sem_csp', 'media', alvo, 'Sem Content-Security-Policy: um XSS roda qualquer script e manda a sessão do Supabase (localStorage) para fora.');
      else for (const [sev, msg] of analisarCsp(csp).out) add('csp_fraca', sev, `${alvo} :: ${msg.slice(0, 40)}`, msg);
      const xfo = h('x-frame-options');
      if (!xfo && !(csp || '').includes('frame-ancestors')) add('sem_antiframe', 'media', alvo, 'Sem X-Frame-Options nem frame-ancestors: o site pode ser embutido em iframe (clickjacking).');
      if ((h('x-content-type-options') || '').toLowerCase() !== 'nosniff') add('sem_nosniff', 'baixa', alvo, 'Sem X-Content-Type-Options: nosniff.');
      if (!h('referrer-policy')) add('sem_referrer_policy', 'baixa', alvo, 'Sem Referrer-Policy: URLs com token/ids vazam no Referer.');
      if (!h('permissions-policy')) add('sem_permissions_policy', 'baixa', alvo, 'Sem Permissions-Policy (câmera, microfone, geolocalização).');
      if (h('access-control-allow-origin') === '*' && h('access-control-allow-credentials') === 'true') add('cors_app', 'media', alvo, 'O site responde CORS * com credenciais.');
      if (h('x-powered-by')) add('x_powered_by', 'info', alvo, `Expõe X-Powered-By: ${h('x-powered-by')}.`);
      contexto.headers = Object.fromEntries(r.headers.entries());
    } catch (e) {
      add('site_inacessivel', 'info', cfg.appUrl, `Não consegui acessar o site: ${e.message}`);
    }
  }

  // Prova externa: o que a anon key lê pela REST (confirma os achados do banco de fora)
  if (cfg.rede && cfg.supabaseUrl && cfg.anonKey) {
    log('web: prova externa na REST do Supabase com a anon key');
    const alvos = contexto.tabelasAnon || [];
    for (const t of alvos.slice(0, 30)) {
      try {
        const r = await buscar(`${cfg.supabaseUrl}/rest/v1/${encodeURIComponent(t)}?select=*&limit=1`, {
          headers: { apikey: cfg.anonKey, authorization: `Bearer ${cfg.anonKey}`, prefer: 'count=exact', range: '0-0' },
        }, 10000);
        const total = (r.headers.get('content-range') || '').split('/')[1];
        if (r.ok && total && total !== '0' && total !== '*') {
          add('rest_anon_confirmado', 'critica', `rest:${t}`, `PROVADO pela internet: GET /rest/v1/${t} com a anon key devolve dados (total=${total}).`, { tabela: t, schema: 'public' });
        }
      } catch { /* ignora */ }
    }
    try {
      const r = await buscar(`${cfg.supabaseUrl}/rest/v1/`, { headers: { apikey: cfg.anonKey, authorization: `Bearer ${cfg.anonKey}` } }, 10000);
      if (r.ok) {
        const j = await r.json().catch(() => null);
        const n = j?.paths ? Object.keys(j.paths).length : 0;
        if (n) add('openapi_exposto', 'info', 'rest:/', `A raiz /rest/v1/ entrega a especificação OpenAPI com ${n} caminhos (lista de tabelas, colunas e RPCs) para quem tem a anon key.`);
      }
    } catch { /* ignora */ }
  }
  return { achados };
}
