// Segredos: arquivos do repo, histórico do git (gitleaks, se instalado), .env versionado,
// variáveis públicas (VITE_/NEXT_PUBLIC_) com nome de segredo, e o bundle JS (dist/ e o site no ar).
import { join, extname } from 'node:path';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { listarArquivos, lerTexto, linhaDe, mascarar, decodificarJwt, temComando, rodar, buscar, log } from '../util.mjs';

// Regras próprias (o gitleaks não conhece as chaves novas do Supabase).
const REGRAS = [
  { id: 'jwt', re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, jwt: true },
  { id: 'supabase_secret_key', re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g, sev: 'critica', nome: 'Chave secreta do Supabase (sb_secret_)' },
  { id: 'stripe_secret', re: /\b[rs]k_live_[0-9A-Za-z]{20,}/g, sev: 'critica', nome: 'Chave secreta da Stripe (live)' },
  { id: 'stripe_webhook', re: /\bwhsec_[0-9A-Za-z]{20,}/g, sev: 'alta', nome: 'Segredo de webhook da Stripe' },
  { id: 'openai', re: /\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g, sev: 'critica', nome: 'Chave da OpenAI' },
  { id: 'anthropic', re: /\bsk-ant-[A-Za-z0-9_-]{30,}/g, sev: 'critica', nome: 'Chave da Anthropic' },
  { id: 'aws', re: /\bAKIA[0-9A-Z]{16}\b/g, sev: 'critica', nome: 'Chave de acesso AWS' },
  { id: 'google', re: /\bAIza[0-9A-Za-z_-]{35}\b/g, sev: 'media', nome: 'Chave de API do Google (confira restrição por domínio)' },
  { id: 'github', re: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/g, sev: 'critica', nome: 'Token do GitHub' },
  { id: 'slack', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, sev: 'alta', nome: 'Token do Slack' },
  { id: 'elevenlabs', re: /\bsk_[a-f0-9]{48}\b/g, sev: 'alta', nome: 'Chave da ElevenLabs' },
  { id: 'resend', re: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}/g, sev: 'alta', nome: 'Chave da Resend' },
  { id: 'postgres_url', re: /postgres(?:ql)?:\/\/[^:\s/'"`]+:[^@\s'"`]{6,}@[^\s'"`]+/g, sev: 'critica', nome: 'String de conexão do Postgres com senha' },
  { id: 'chave_privada', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, sev: 'critica', nome: 'Chave privada' },
  { id: 'mercadopago', re: /\bAPP_USR-\d{10,}-\d{6}-[a-f0-9]{32}-\d+/g, sev: 'critica', nome: 'Access token do Mercado Pago' },
  { id: 'asaas', re: /\$aact_[A-Za-z0-9_]{20,}/g, sev: 'critica', nome: 'Chave da Asaas' },
];
const PUBLICO_COM_NOME_DE_SEGREDO = /\b(VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(SERVICE_ROLE|SECRET|PRIVATE|PASSWORD|SENHA|OPENAI|ANTHROPIC|CLAUDE|GEMINI|STRIPE_SK|SK_LIVE|ACCESS_TOKEN|DB_URL|DATABASE_URL|WEBHOOK_SECRET|ELEVENLABS|RESEND)[A-Z0-9_]*\b/g;
const EXT_TEXTO = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.json', '.env', '.toml', '.yaml', '.yml', '.md', '.sql', '.py', '.sh', '.html', '.vue', '.svelte', '.txt', '.example', '.local', '']);
const IGNORAR_ARQ = /(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb|\.min\.js\.map|\.map)$/;

function varrerTexto(texto, origem, achados, vistos, contexto = 'repo') {
  for (const regra of REGRAS) {
    regra.re.lastIndex = 0;
    let m;
    while ((m = regra.re.exec(texto))) {
      const valor = m[0];
      let sev = regra.sev, nome = regra.nome;
      if (regra.jwt) {
        const p = decodificarJwt(valor);
        if (!p) continue;
        if (p.role === 'service_role') { sev = 'critica'; nome = 'JWT service_role do Supabase (ignora todo o RLS)'; }
        else if (p.role === 'anon') continue; // anon key é pública por definição
        else if (p.role === 'authenticated' || p.sub) { sev = 'media'; nome = 'JWT de usuário fixo no código'; }
        else continue;
      }
      if (contexto === 'bundle' && sev === 'media' && regra.id === 'google') sev = 'baixa';
      const chave = `${regra.id}:${valor}`;
      if (vistos.has(chave + origem)) continue;
      vistos.add(chave + origem);
      const local = contexto === 'repo' ? `${origem}:${linhaDe(texto, m.index)}` : origem;
      achados.push({
        check: contexto === 'bundle' ? 'segredo_no_bundle' : 'segredo_no_repo', categoria: 'segredos',
        severidade: contexto === 'bundle' && sev !== 'baixa' ? 'critica' : sev,
        objeto: `${local} :: ${regra.id}`,
        detalhe: `${nome}: ${mascarar(valor)}${contexto === 'bundle' ? ' — está no JavaScript que vai para o navegador de qualquer visitante.' : ''}`,
        arquivo: origem,
      });
    }
  }
}

export async function checarSegredos(cfg) {
  const achados = [];
  const vistos = new Set();
  const raiz = cfg.raiz;
  const arquivos = listarArquivos(raiz).filter((a) => EXT_TEXTO.has(extname(a).toLowerCase()) || /\.env/.test(a)).filter((a) => !IGNORAR_ARQ.test(a));
  log(`segredos: ${arquivos.length} arquivos do repo`);
  for (const a of arquivos) {
    const t = lerTexto(join(raiz, a));
    if (!t) continue;
    varrerTexto(t, a, achados, vistos, 'repo');
    PUBLICO_COM_NOME_DE_SEGREDO.lastIndex = 0;
    let m;
    while ((m = PUBLICO_COM_NOME_DE_SEGREDO.exec(t))) {
      const k = `pub:${m[0]}`;
      if (vistos.has(k)) continue;
      vistos.add(k);
      achados.push({ check: 'segredo_em_variavel_publica', categoria: 'segredos', severidade: 'alta',
        objeto: `${a}:${linhaDe(t, m.index)} :: ${m[0]}`,
        detalhe: `A variável ${m[0]} tem prefixo público: o bundler (Vite/Next) embute o valor no JavaScript do navegador.`, arquivo: a });
    }
  }

  // .env versionado no git
  if (existsSync(join(raiz, '.git'))) {
    const r = rodar('git', ['-C', raiz, 'ls-files']);
    const envs = r.stdout.split('\n').filter((f) => /(^|\/)\.env(\.[a-z]+)?$/.test(f) && !/example|sample|template/.test(f));
    for (const f of envs) {
      const t = lerTexto(join(raiz, f)) || '';
      const privadas = t.split('\n').filter((l) => /^\s*[A-Z0-9_]+\s*=/.test(l) && !/^\s*(VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC)_/.test(l) && /(KEY|SECRET|TOKEN|PASSWORD|SENHA|DATABASE_URL)/.test(l));
      if (privadas.length) {
        achados.push({ check: 'env_versionado', categoria: 'segredos', severidade: 'alta', objeto: f,
          detalhe: `Arquivo ${f} está no git com ${privadas.length} variável(is) com nome de segredo: ${privadas.map((l) => l.split('=')[0].trim()).join(', ')}.`, arquivo: f });
      }
    }
    // histórico do git com gitleaks (pega segredo apagado num commit antigo)
    if (temComando('gitleaks')) {
      log('segredos: gitleaks no histórico do git');
      const tmp = mkdtempSync(join(tmpdir(), 'varredura-gl-'));
      const rep = join(tmp, 'gitleaks.json');
      let g = rodar('gitleaks', ['git', '--no-banner', '--log-level', 'error', '--redact', '--report-format', 'json', '--report-path', rep, '--exit-code', '0', raiz]);
      if (g.status !== 0) g = rodar('gitleaks', ['detect', '--source', raiz, '--no-banner', '--log-level', 'error', '--redact', '--report-format', 'json', '--report-path', rep, '--exit-code', '0']);
      g.stdout = lerTexto(rep) || '[]';
      rmSync(tmp, { recursive: true, force: true });
      try {
        const lista = JSON.parse(g.stdout.trim() || '[]');
        const jaVistos = new Set(achados.filter((a) => a.arquivo).map((a) => a.arquivo));
        for (const x of lista.slice(0, 200)) {
          if (jaVistos.has(x.File)) continue; // já reportado no código atual
          const k = `gl:${x.RuleID}:${x.File}:${x.Commit}`;
          if (vistos.has(k)) continue;
          vistos.add(k);
          achados.push({ check: 'segredo_no_historico', categoria: 'segredos', severidade: 'alta',
            objeto: `${x.File}:${x.StartLine} @ ${String(x.Commit || '').slice(0, 8)} :: ${x.RuleID}`,
            detalhe: `gitleaks: ${x.Description} no commit ${String(x.Commit || '').slice(0, 8)} (${x.Date || ''}). Mesmo apagado do código atual, o valor continua no histórico.`, arquivo: x.File });
        }
      } catch { /* saída inesperada do gitleaks */ }
    }
  }

  // bundle local já gerado
  for (const d of ['dist', 'build', '.next/static', 'out']) {
    const dir = join(raiz, d);
    if (!existsSync(dir)) continue;
    for (const a of listarArquivos(dir, ['.js', '.mjs', '.html'], { incluirIgnorados: true }).slice(0, 400)) {
      const t = lerTexto(join(dir, a));
      if (t) varrerTexto(t, `${d}/${a}`, achados, vistos, 'bundle');
    }
  }
  // bundle publicado
  if (cfg.rede && cfg.appUrl) {
    try {
      const html = await (await buscar(cfg.appUrl)).text();
      const scripts = [...html.matchAll(/<script[^>]+src=["']([^"']+\.m?js[^"']*)["']/g)].map((m) => new URL(m[1], cfg.appUrl).href);
      const fila = [...new Set(scripts)];
      const lidos = new Set();
      while (fila.length && lidos.size < 40) {
        const u = fila.shift();
        if (lidos.has(u) || new URL(u).origin !== new URL(cfg.appUrl).origin) continue;
        lidos.add(u);
        const js = await (await buscar(u)).text();
        varrerTexto(js, u.replace(cfg.appUrl, ''), achados, vistos, 'bundle');
        for (const m of js.matchAll(/["'`](\/?assets\/[^"'`]+\.js)["'`]/g)) fila.push(new URL(m[1], cfg.appUrl).href);
      }
      log(`segredos: ${lidos.size} arquivos JS do site publicado`);
    } catch (e) {
      achados.push({ check: 'bundle_inacessivel', categoria: 'segredos', severidade: 'info', objeto: cfg.appUrl, detalhe: `Não consegui baixar o site para varrer o bundle: ${e.message}` });
    }
  }
  return { achados };
}
