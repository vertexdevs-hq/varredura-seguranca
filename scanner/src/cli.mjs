#!/usr/bin/env node
// varredura-seguranca: CLI determinística. O agente do Claude Code (/varredura-seguranca) roda isto
// e depois aprofunda; a rotina diária (cron) roda isto sozinha e gera o relatório datado.
import { resolve, join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFileSync, mkdirSync } from 'node:fs';
import { carregarConfig } from './config.mjs';
import { modoBanco, consultarTexto } from './db.mjs';
import { checarBanco } from './checks/banco.mjs';
import { checarEdge } from './checks/edge.mjs';
import { checarSegredos } from './checks/segredos.mjs';
import { checarWeb } from './checks/web.mjs';
import { checarDeps } from './checks/deps.mjs';
import { checarFront } from './checks/front.mjs';
import { checarClaude } from './checks/claude.mjs';
import { enriquecer } from './catalogo.mjs';
import { gerarRelatorio } from './relatorio.mjs';
import { SEVERIDADES, idAchado, rodar, temComando, log } from './util.mjs';

const AQUI = dirname(fileURLToPath(import.meta.url));
const VERSAO = readFileSync(join(AQUI, '..', '..', 'VERSION'), 'utf8').trim();
const BIN = resolve(AQUI, '..', 'bin', 'varredura');

function args(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=');
      if (v !== undefined) o[k] = v;
      else if (argv[i + 1] && !argv[i + 1].startsWith('--') && ['raiz', 'config', 'so', 'falhar-em', 'hora'].includes(k)) o[k] = argv[++i];
      else o[k] = true;
    } else o._.push(a);
  }
  return o;
}

const MODULOS = {
  banco: ['Banco (RLS, policies, grants, SECURITY DEFINER, views, storage, isolamento, escalada)', checarBanco],
  edge: ['Edge functions e Auth (verify_jwt, claims, HMAC, CORS, IDOR)', checarEdge],
  segredos: ['Segredos (repo, histórico git, bundle)', checarSegredos],
  web: ['Web (headers, CSP, Vercel, prova externa REST)', checarWeb],
  deps: ['Dependências (CVEs)', checarDeps],
  front: ['Front React (OWASP Top 10)', checarFront],
  claude: ['Configuração do Claude Code', checarClaude],
};

async function run(o) {
  const raiz = resolve(o.raiz || process.cwd());
  const cfg = carregarConfig(raiz, o.config);
  if (o['sem-rede']) cfg.rede = false;
  const so = o.so ? String(o.so).split(',') : Object.keys(MODULOS);
  const achados = [];
  const cobertura = {};
  const ctx = {};
  for (const nome of Object.keys(MODULOS)) {
    const [rotulo, fn] = MODULOS[nome];
    if (!so.includes(nome)) { cobertura[rotulo] = 'não pedido'; continue; }
    try {
      const r = await fn(cfg, ctx);
      if (r.pulado) { cobertura[rotulo] = `⚠️ pulado: ${r.pulado}`; continue; }
      if (nome === 'banco') ctx.tabelasAnon = r.achados.filter((a) => ['anon_le_dados', 'tabela_sem_rls', 'policy_true_anon'].includes(a.check) && a.schema === 'public').map((a) => a.tabela);
      achados.push(...r.achados);
      cobertura[rotulo] = `✅ ${r.achados.length} achado(s)` +
        (nome === 'banco' && r.usuariosTeste?.length >= 2 ? ' · isolamento provado com 2 usuários' : '') +
        (nome === 'edge' ? ` · ${r.funcoes?.length || 0} função(ões)` : '') +
        (nome === 'front' ? ` · ${r.arquivos} arquivo(s)` : '') +
        (nome === 'web' && !cfg.appUrl ? ' · sem APP_URL (só vercel.json)' : '');
    } catch (e) {
      cobertura[rotulo] = `❌ erro: ${e.message.slice(0, 200)}`;
      log(`módulo ${nome} falhou: ${e.message}`);
    }
  }
  const ignorar = new Set(cfg.ignorar);
  const vistos = new Set();
  const finais = [];
  for (const a of achados) {
    const id = idAchado(a.check, a.objeto);
    if (vistos.has(id) || ignorar.has(id) || ignorar.has(a.check)) continue;
    vistos.add(id);
    finais.push(enriquecer({ id, ...a }));
  }
  // dentro da mesma severidade: chave mestra vazada e provas primeiro, causa antes de sintoma
  const ORDEM = ['segredo_no_bundle', 'chave_privilegiada_no_cliente', 'segredo_no_repo', 'rest_anon_confirmado', 'tabela_sem_rls',
    'anon_le_dados', 'vazamento_entre_tenants', 'escalada_tabela_papeis', 'escalada_coluna_poder', 'policy_user_metadata',
    'sql_dinamico_exposto', 'edge_aberta', 'policy_true_anon', 'view_fura_rls', 'auth_users_exposto', 'funcao_rede_exposta'];
  const peso = (a) => { const i = ORDEM.indexOf(a.check); return i < 0 ? 99 : i; };
  finais.sort((x, y) => SEVERIDADES.indexOf(x.severidade) - SEVERIDADES.indexOf(y.severidade) || peso(x) - peso(y) || x.categoria.localeCompare(y.categoria));
  const rel = gerarRelatorio(cfg, { achados: finais, cobertura, versao: VERSAO, modoBanco: modoBanco(cfg) });
  const c = rel.contagem;
  console.log(`Relatório: ${rel.caminhoMd}`);
  console.log(`Dados:     ${rel.caminhoJson}`);
  console.log(`Críticas ${c.critica} · Altas ${c.alta} · Médias ${c.media} · Baixas ${c.baixa} · Info ${c.info}`);
  const limite = o['falhar-em'];
  if (limite && SEVERIDADES.includes(limite)) {
    const ate = SEVERIDADES.indexOf(limite);
    if (finais.some((a) => SEVERIDADES.indexOf(a.severidade) <= ate)) process.exitCode = 2;
  }
}

function linhaCron(raiz, hora, comClaude) {
  const [h, m] = (hora || '07:00').split(':').map(Number);
  const logf = join(raiz, 'relatorios-seguranca', 'rotina.log');
  let cmd = `cd "${raiz}" && "${BIN}" run >> "${logf}" 2>&1`;
  if (comClaude) {
    cmd += ` ; command -v claude >/dev/null && claude -p "/varredura-seguranca diaria" --allowedTools "Bash Read Grep Glob Write" >> "${logf}" 2>&1`;
  }
  return `${m || 0} ${h} * * * PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:$HOME/.local/bin" ${cmd} # varredura-seguranca:${raiz}`;
}

function agendar(o) {
  const raiz = resolve(o.raiz || process.cwd());
  if (!temComando('crontab')) { console.error('crontab não encontrado. Use a rotina do Claude Code (/schedule) descrita no README.'); process.exit(1); }
  mkdirSync(join(raiz, 'relatorios-seguranca'), { recursive: true });
  const atual = rodar('crontab', ['-l']).stdout.split('\n').filter((l) => l && !l.includes(`# varredura-seguranca:${raiz}`));
  atual.push(linhaCron(raiz, o.hora || o._[1], !!o['com-claude']));
  const r = rodar('crontab', ['-'], { input: atual.join('\n') + '\n' });
  if (r.status !== 0) { console.error(r.stderr); process.exit(1); }
  console.log(`Rotina diária agendada às ${o.hora || o._[1] || '07:00'} para ${raiz}${o['com-claude'] ? ' (com análise do Claude Code)' : ''}.`);
  console.log('Conferir: crontab -l | grep varredura-seguranca');
}

function desagendar(o) {
  const raiz = resolve(o.raiz || process.cwd());
  const atual = rodar('crontab', ['-l']).stdout.split('\n').filter((l) => l && !l.includes(`# varredura-seguranca:${raiz}`));
  rodar('crontab', ['-'], { input: atual.join('\n') + '\n' });
  console.log(`Rotina removida para ${raiz}.`);
}

function doctor(o) {
  const raiz = resolve(o.raiz || process.cwd());
  const cfg = carregarConfig(raiz, o.config);
  const ok = (b) => (b ? '✅' : '⚠️ ');
  console.log(`varredura-seguranca v${VERSAO}  ·  projeto: ${raiz}`);
  console.log(`${ok(cfg.arquivoConfig)} config: ${cfg.arquivoConfig || 'sem .varredura.env (copie de .varredura.env.example)'}`);
  console.log(`${ok(modoBanco(cfg))} banco: ${modoBanco(cfg) || 'sem acesso (DATABASE_URL + psql, ou SUPABASE_ACCESS_TOKEN + SUPABASE_PROJECT_REF)'}`);
  console.log(`${ok(cfg.supabaseUrl && cfg.anonKey)} prova externa REST: ${cfg.supabaseUrl ? 'SUPABASE_URL ok' : 'sem SUPABASE_URL'}${cfg.anonKey ? ', anon key ok' : ', sem SUPABASE_ANON_KEY'}`);
  console.log(`${ok(cfg.accessToken)} Management API (edge publicadas, config de Auth): ${cfg.accessToken ? 'ok' : 'sem SUPABASE_ACCESS_TOKEN'}`);
  console.log(`${ok(cfg.appUrl)} site (headers/CSP/bundle): ${cfg.appUrl || 'sem APP_URL'}`);
  console.log(`${ok(temComando('psql'))} psql · ${ok(temComando('gitleaks'))} gitleaks (histórico do git) · ${ok(temComando('npm'))} npm`);
  const cron = temComando('crontab') ? rodar('crontab', ['-l']).stdout.includes(`# varredura-seguranca:${raiz}`) : false;
  console.log(`${ok(cron)} rotina diária: ${cron ? 'agendada' : 'não agendada (varredura agendar 07:00)'}`);
}

const AJUDA = `varredura-seguranca v${VERSAO}

  varredura run [--so banco,edge,segredos,web,deps,front,claude] [--sem-rede] [--falhar-em critica|alta|media]
  varredura sql "select ..."      consulta SOMENTE LEITURA no banco configurado (usada pelos agentes)
  varredura agendar [HH:MM] [--com-claude]   rotina diária no cron (relatório datado todo dia)
  varredura desagendar
  varredura doctor               confere configuração e o que vai rodar

  Opções gerais: --raiz <projeto> (padrão: pasta atual)  --config <arquivo> (padrão: .varredura.env)`;

const o = args(process.argv.slice(2));
const cmd = o._[0];
try {
  if (cmd === 'run') await run(o);
  else if (cmd === 'sql') {
    const cfg = carregarConfig(resolve(o.raiz || process.cwd()), o.config);
    console.log(await consultarTexto(cfg, o._.slice(1).join(' ')));
  } else if (cmd === 'agendar') agendar(o);
  else if (cmd === 'desagendar') desagendar(o);
  else if (cmd === 'doctor') doctor(o);
  else if (o.versao || o.version) console.log(VERSAO);
  else console.log(AJUDA);
} catch (e) {
  console.error(`erro: ${e.message}`);
  process.exit(1);
}
