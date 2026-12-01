// Edge functions (Supabase): verify_jwt, leitura de claims, IDOR, HMAC de webhook, CORS, SSRF.
// Fonte: supabase/functions/* + supabase/config.toml; e, com token, a lista publicada na Management API.
import { readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { lerTexto, buscar } from '../util.mjs';
import { managementGet } from '../db.mjs';

const RE = {
  serviceRole: /SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE|service_role|SB_SECRET|sb_secret_/,
  authCheck: /auth\.getUser\s*\(|auth\.getClaims\s*\(|jwtVerify\s*\(|createRemoteJWKSet|verifyJwt|verify_jwt|jose\.|djwt|verify\s*\(\s*(token|jwt)/,
  decodeSemVerificar: /atob\s*\([^)]*split\s*\(\s*['"]\.['"]\s*\)\s*\[\s*1\s*\]|jwt[-_]?decode|jwtDecode|decode\s*\(\s*(token|jwt)\b|Buffer\.from\([^)]*split\(['"]\.['"]\)\[1\]/i,
  bodyIdentidade: /(body|payload|json|data|params|req\.body|await\s+req\.json\(\))\??\.(user_?id|userId|tenant_?id|tenantId|org_?id|orgId|organization_?id|company_?id|empresa_?id|account_?id|role|is_admin)\b|\{\s*[^}]*\b(user_id|userId|tenant_id|org_id|organization_id|role)\b[^}]*\}\s*=\s*(await\s+req\.json|body|payload)/,
  escritaBanco: /\.(insert|update|upsert|delete|rpc)\s*\(/,
  webhookNome: /webhook|stripe|hook|callback|notif|ipn|asaas|mercado_?pago|pagarme|pagseguro|hotmart|kiwify|eduzz|evolution|z-?api|whatsapp|twilio|resend|clerk|github|slack|zernio|meta/i,
  hmac: /constructEvent(Async)?\s*\(|createHmac|crypto\.subtle\.(verify|importKey|sign)|timingSafeEqual|svix|new\s+Webhook\s*\(|verifySignature|validateRequest|x-hub-signature|stripe-signature|x-signature|x-webhook-signature|webhook-signature|x-twilio-signature|hmac/i,
  segredoHeader: /headers\.get\(\s*['"][^'"]*(secret|token|signature|api[-_]?key|authorization)[^'"]*['"]\s*\)/i,
  comparaFraca: /(signature|assinatura|sig|hmac|digest|secret|token)\w*\s*(===|!==|==|!=)\s*\w+/i,
  corsEstrela: /['"]?Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]/i,
  corsCredenciais: /Access-Control-Allow-Credentials['"]?\s*[:,]\s*['"]?true/i,
  corsReflete: /Access-Control-Allow-Origin['"]?\s*[:,]\s*(req\.headers\.get\(\s*['"]origin['"]\)|origin\b)/i,
  ssrf: /fetch\s*\(\s*(body|payload|params|url|data|json|input|req)\b[^,)]*\.(url|link|endpoint|callback|webhook|target)/i,
  sqlConcat: /\.(rpc|query|sql|execute)\s*\(\s*`[^`]*\$\{|\.or\s*\(\s*`[^`]*\$\{|\.filter\s*\(\s*[^,]+,\s*[^,]+,\s*`[^`]*\$\{/,
};

function lerConfigToml(raiz) {
  const txt = lerTexto(join(raiz, 'supabase', 'config.toml')) || '';
  const mapa = {};
  let atual = null;
  for (const linha of txt.split('\n')) {
    const sec = linha.match(/^\s*\[functions\.([^\]]+)\]/);
    if (sec) { atual = sec[1].replace(/['"]/g, ''); mapa[atual] = mapa[atual] || {}; continue; }
    if (/^\s*\[/.test(linha)) { atual = null; continue; }
    const v = linha.match(/^\s*verify_jwt\s*=\s*(true|false)/);
    if (atual && v) mapa[atual].verify_jwt = v[1] === 'true';
  }
  return mapa;
}

function lerCodigoFuncao(dir) {
  let txt = '';
  const pilha = [dir];
  while (pilha.length) {
    const d = pilha.pop();
    let itens = [];
    try { itens = readdirSync(d, { withFileTypes: true }); } catch { continue; }
    for (const it of itens) {
      const p = join(d, it.name);
      if (it.isDirectory() && it.name !== 'node_modules') pilha.push(p);
      else if (/\.(ts|js|mjs|tsx)$/.test(it.name)) txt += `\n//#ARQUIVO ${p}\n` + (lerTexto(p) || '');
    }
  }
  return txt;
}

export async function checarEdge(cfg) {
  const achados = [];
  const raiz = cfg.raiz;
  const dirFns = join(raiz, 'supabase', 'functions');
  const toml = lerConfigToml(raiz);
  const funcoes = {};
  if (existsSync(dirFns)) {
    for (const it of readdirSync(dirFns, { withFileTypes: true })) {
      if (!it.isDirectory() || it.name.startsWith('_') || it.name.startsWith('.')) continue;
      funcoes[it.name] = { nome: it.name, codigo: lerCodigoFuncao(join(dirFns, it.name)), verify_jwt: toml[it.name]?.verify_jwt, fonte: 'repo' };
    }
  }
  // publicadas (verdade de produção) — vencem o config.toml
  const publicadas = await managementGet(cfg, '/functions').catch(() => null);
  if (Array.isArray(publicadas)) {
    for (const f of publicadas) {
      funcoes[f.slug] = { ...(funcoes[f.slug] || { nome: f.slug, codigo: '' }), verify_jwt: f.verify_jwt, publicada: true };
    }
  }

  for (const f of Object.values(funcoes)) {
    const c = f.codigo || '';
    const temCodigo = c.length > 0;
    const vj = f.verify_jwt; // undefined = padrão do Supabase (true)
    const semJwtGateway = vj === false;
    const autentica = RE.authCheck.test(c);
    const usaService = RE.serviceRole.test(c);
    const escreve = RE.escritaBanco.test(c);
    const ehWebhook = RE.webhookNome.test(f.nome) || /webhook/i.test(c.slice(0, 4000));
    const temHmac = RE.hmac.test(c);
    const temSegredoHeader = RE.segredoHeader.test(c);
    const obj = `edge:${f.nome}`;
    const onde = (re) => {
      const m = c.match(re); if (!m) return '';
      const ini = c.lastIndexOf('//#ARQUIVO ', m.index); if (ini < 0) return '';
      const fimCab = c.indexOf('\n', ini);
      const arq = c.slice(ini + 11, fimCab).replace(raiz + '/', '');
      return ` (${arq}:${c.slice(fimCab + 1, m.index).split('\n').length})`;
    };

    if (semJwtGateway && temCodigo && !autentica && !temHmac && !temSegredoHeader && (usaService || escreve)) {
      achados.push({ check: 'edge_aberta', categoria: 'edge', severidade: 'critica', objeto: obj, funcao: f.nome,
        detalhe: `verify_jwt=false, o código não valida JWT, assinatura nem segredo, e ${usaService ? 'usa a service role' : 'escreve no banco'}. Qualquer pessoa com a URL executa.` });
    } else if (semJwtGateway && ehWebhook && temCodigo && !temHmac) {
      achados.push({ check: 'webhook_sem_hmac', categoria: 'edge', severidade: temSegredoHeader ? 'media' : 'alta', objeto: obj, funcao: f.nome,
        detalhe: temSegredoHeader
          ? 'Webhook confere só um segredo fixo no header (sem HMAC do corpo): quem vazar o segredo forja eventos; não há proteção contra replay.'
          : 'Webhook público (verify_jwt=false) sem verificação de assinatura HMAC: qualquer um forja eventos (pagamento aprovado, mensagem recebida).' });
    } else if (semJwtGateway && !temCodigo) {
      achados.push({ check: 'edge_sem_jwt_sem_codigo', categoria: 'edge', severidade: 'media', objeto: obj, funcao: f.nome,
        detalhe: 'Função publicada com verify_jwt=false e o código não está no repo para conferir a autenticação própria.' });
    }
    if (!temCodigo) continue;
    if (RE.decodeSemVerificar.test(c) && !autentica) {
      achados.push({ check: 'claims_sem_verificar', categoria: 'edge', severidade: 'alta', objeto: obj, funcao: f.nome,
        detalhe: `Lê as claims do JWT decodificando o base64 sem validar a assinatura${onde(RE.decodeSemVerificar)}. Um token forjado passa.` });
    }
    if (usaService && RE.bodyIdentidade.test(c)) {
      achados.push({ check: 'edge_idor', categoria: 'edge', severidade: 'alta', objeto: obj, funcao: f.nome,
        detalhe: `Usa a service role (ignora RLS) e pega user_id/tenant/role do corpo da requisição${onde(RE.bodyIdentidade)}. O chamador age em nome de outro usuário/cliente.` });
    }
    if (ehWebhook && temHmac && RE.comparaFraca.test(c) && !/timingSafeEqual|crypto\.subtle\.verify|constructEvent/.test(c)) {
      achados.push({ check: 'hmac_comparacao_fraca', categoria: 'edge', severidade: 'baixa', objeto: obj, funcao: f.nome,
        detalhe: `Compara assinatura com ===${onde(RE.comparaFraca)}: vulnerável a ataque de tempo. Use comparação em tempo constante.` });
    }
    if ((RE.corsEstrela.test(c) || RE.corsReflete.test(c)) && RE.corsCredenciais.test(c)) {
      achados.push({ check: 'cors_credenciais', categoria: 'edge', severidade: 'media', objeto: obj, funcao: f.nome,
        detalhe: 'CORS aceita qualquer origem (ou reflete a origem) junto com Allow-Credentials: outro site chama a função com a sessão do usuário.' });
    }
    if (RE.ssrf.test(c)) {
      achados.push({ check: 'edge_ssrf', categoria: 'edge', severidade: 'media', objeto: obj, funcao: f.nome,
        detalhe: `Faz fetch numa URL vinda do corpo da requisição${onde(RE.ssrf)} (SSRF): o atacante usa a função para alcançar serviços internos.` });
    }
    if (RE.sqlConcat.test(c)) {
      achados.push({ check: 'edge_injecao', categoria: 'edge', severidade: 'media', objeto: obj, funcao: f.nome,
        detalhe: `Monta filtro/consulta concatenando entrada com template string${onde(RE.sqlConcat)} (injeção em filtro PostgREST/SQL).` });
    }
  }

  // CORS ao vivo das funções publicadas (OPTIONS com origem estranha; não executa nada)
  if (cfg.rede && cfg.supabaseUrl) {
    for (const f of Object.values(funcoes).slice(0, 25)) {
      try {
        const r = await buscar(`${cfg.supabaseUrl}/functions/v1/${f.nome}`, { method: 'OPTIONS', headers: { origin: 'https://site-atacante.example', 'access-control-request-method': 'POST' } }, 8000);
        const acao = r.headers.get('access-control-allow-origin');
        const cred = r.headers.get('access-control-allow-credentials');
        if (acao === 'https://site-atacante.example' && cred === 'true') {
          achados.push({ check: 'cors_credenciais', categoria: 'edge', severidade: 'media', objeto: `edge:${f.nome}`, funcao: f.nome,
            detalhe: 'PROVADO ao vivo: a função reflete qualquer Origin com Allow-Credentials=true.' });
        }
      } catch { /* função inexistente/offline: ignora */ }
    }
  }

  // Configuração de Auth (só com token da Management API)
  const auth = await managementGet(cfg, '/config/auth').catch(() => null);
  if (auth) {
    const add = (check, severidade, detalhe) => achados.push({ check, categoria: 'auth', severidade, objeto: 'auth.config', detalhe });
    if (auth.mailer_autoconfirm) add('auth_autoconfirm', 'media', 'Confirmação de e-mail desligada: qualquer um cria conta com o e-mail de outra pessoa.');
    if (auth.external_anonymous_users_enabled) add('auth_anonimo', 'media', 'Login anônimo ligado: todo visitante vira "authenticated". Policies que só checam TO authenticated ficam abertas.');
    const allow = String(auth.uri_allow_list || '');
    if (/(^|,)\s*\*\*|https?:\/\/\*\.(vercel\.app|netlify\.app|lovable\.app|lovableproject\.com)|\*\*$/.test(allow)) add('auth_redirect_curinga', 'alta', `Lista de redirect com curinga amplo (${allow.slice(0, 200)}): um preview de terceiro recebe o token de login.`);
    if ((auth.password_min_length || 6) < 8) add('auth_senha_curta', 'baixa', `Senha mínima de ${auth.password_min_length || 6} caracteres.`);
    if (auth.password_hibp_enabled === false) add('auth_senha_vazada', 'baixa', 'Proteção contra senha vazada (HaveIBeenPwned) desligada.');
    if (auth.security_captcha_enabled === false && auth.disable_signup === false) add('auth_sem_captcha', 'baixa', 'Cadastro aberto sem captcha: criação de contas em massa por robô.');
    if ((auth.jwt_exp || 3600) > 86400) add('auth_jwt_longo', 'baixa', `JWT dura ${auth.jwt_exp}s: token roubado vale por muito tempo.`);
  }
  return { achados, funcoes: Object.keys(funcoes) };
}
