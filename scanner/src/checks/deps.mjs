// CVEs das dependências: npm audit (package-lock) / pnpm audit; fallback na base OSV (osv.dev)
// para o lockfile e para os imports esm.sh/npm: das edge functions (Deno).
import { join } from 'node:path';
import { existsSync, readdirSync } from 'node:fs';
import { rodar, temComando, lerTexto, buscar, log } from '../util.mjs';

const MAPA_SEV = { critical: 'critica', high: 'alta', moderate: 'media', medium: 'media', low: 'baixa', info: 'info' };

function deNpmAudit(json, origem) {
  const out = [];
  const vulns = json.vulnerabilities || {};
  for (const [pkg, v] of Object.entries(vulns)) {
    const vias = (v.via || []).filter((x) => typeof x === 'object');
    if (!vias.length) continue; // é só transitiva de outra já listada
    const ids = vias.map((x) => (x.url || '').split('/').pop() || x.source).filter(Boolean);
    out.push({
      check: 'dependencia_vulneravel', categoria: 'dependencias', severidade: MAPA_SEV[v.severity] || 'media',
      objeto: `${origem} :: ${pkg}@${v.range || ''}`,
      detalhe: `${pkg} (${v.isDirect ? 'direta' : 'transitiva'}): ${vias.map((x) => x.title).slice(0, 3).join('; ')}. ${ids.slice(0, 4).join(', ')}.` +
        (v.fixAvailable ? ` Correção disponível${typeof v.fixAvailable === 'object' ? `: ${v.fixAvailable.name}@${v.fixAvailable.version}` : ''}.` : ' Sem versão corrigida ainda.'),
      pacote: pkg, correcaoDisponivel: !!v.fixAvailable,
    });
  }
  return out;
}

async function osvLote(pacotes) {
  // pacotes: [{name, version, origem}]
  const achados = [];
  for (let i = 0; i < pacotes.length; i += 500) {
    const lote = pacotes.slice(i, i + 500);
    const r = await buscar('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: lote.map((p) => ({ package: { name: p.name, ecosystem: 'npm' }, version: p.version })) }) }, 30000);
    if (!r.ok) throw new Error(`OSV ${r.status}`);
    const j = await r.json();
    (j.results || []).forEach((res, k) => { if (res.vulns?.length) achados.push({ ...lote[k], ids: res.vulns.map((v) => v.id) }); });
  }
  const out = [];
  const cache = {};
  for (const a of achados.slice(0, 60)) {
    let sev = 'media', resumo = '';
    const id = a.ids[0];
    try {
      cache[id] = cache[id] || await (await buscar(`https://api.osv.dev/v1/vulns/${id}`, {}, 15000)).json();
      const d = cache[id];
      sev = MAPA_SEV[String(d.database_specific?.severity || '').toLowerCase()] || 'media';
      resumo = d.summary || '';
    } catch { /* sem detalhe */ }
    out.push({ check: 'dependencia_vulneravel', categoria: 'dependencias', severidade: sev,
      objeto: `${a.origem} :: ${a.name}@${a.version}`,
      detalhe: `${a.name}@${a.version}: ${resumo || 'vulnerabilidade conhecida'}. ${a.ids.slice(0, 4).join(', ')}.`, pacote: a.name });
  }
  return out;
}

function pacotesDoLock(raiz) {
  const lock = lerTexto(join(raiz, 'package-lock.json'));
  if (!lock) return [];
  try {
    const j = JSON.parse(lock);
    return Object.entries(j.packages || {}).filter(([k, v]) => k.startsWith('node_modules/') && v.version && !v.dev)
      .map(([k, v]) => ({ name: k.split('node_modules/').pop(), version: v.version, origem: 'package-lock.json' }));
  } catch { return []; }
}

function importsDasEdge(raiz) {
  const dir = join(raiz, 'supabase', 'functions');
  if (!existsSync(dir)) return [];
  const out = [];
  const pilha = [dir];
  while (pilha.length) {
    const d = pilha.pop();
    for (const it of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, it.name);
      if (it.isDirectory()) { pilha.push(p); continue; }
      if (!/\.(ts|js|json)$/.test(it.name)) continue;
      const t = lerTexto(p) || '';
      for (const m of t.matchAll(/(?:esm\.sh\/|npm:|cdn\.skypack\.dev\/|jsdelivr\.net\/npm\/)(@?[a-z0-9._-]+(?:\/[a-z0-9._-]+)?)@(\d+\.\d+\.\d+)/gi)) {
        out.push({ name: m[1], version: m[2], origem: `edge:${p.replace(raiz + '/', '')}` });
      }
    }
  }
  return out;
}

export async function checarDeps(cfg) {
  const raiz = cfg.raiz;
  const achados = [];
  const temPkg = existsSync(join(raiz, 'package.json'));
  if (temPkg && !['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'].some((f) => existsSync(join(raiz, f)))) {
    achados.push({ check: 'sem_lockfile', categoria: 'dependencias', severidade: 'baixa', objeto: 'package.json',
      detalhe: 'Sem lockfile versionado: cada build pode puxar versão nova (e comprometida) de uma dependência.' });
  }
  let auditou = false;
  if (cfg.rede && existsSync(join(raiz, 'package-lock.json')) && temComando('npm')) {
    log('deps: npm audit');
    const r = rodar('npm', ['audit', '--json', '--omit=dev', '--package-lock-only'], { cwd: raiz, timeout: 120000 });
    try { const j = JSON.parse(r.stdout); if (j.vulnerabilities) { achados.push(...deNpmAudit(j, 'package-lock.json')); auditou = true; } } catch { /* cai no OSV */ }
  }
  if (!auditou && cfg.rede && existsSync(join(raiz, 'pnpm-lock.yaml')) && temComando('pnpm')) {
    log('deps: pnpm audit');
    const r = rodar('pnpm', ['audit', '--json', '--prod'], { cwd: raiz, timeout: 120000 });
    try {
      const j = JSON.parse(r.stdout);
      for (const a of Object.values(j.advisories || {})) {
        achados.push({ check: 'dependencia_vulneravel', categoria: 'dependencias', severidade: MAPA_SEV[a.severity] || 'media',
          objeto: `pnpm-lock.yaml :: ${a.module_name}@${a.vulnerable_versions}`, detalhe: `${a.module_name}: ${a.title}. ${a.cves?.join(', ') || a.url}. Corrigido em ${a.patched_versions}.`, pacote: a.module_name });
      }
      auditou = true;
    } catch { /* segue */ }
  }
  const extras = importsDasEdge(raiz);
  const lote = [...(auditou ? [] : pacotesDoLock(raiz)), ...extras];
  if (cfg.rede && lote.length) {
    log(`deps: OSV para ${lote.length} pacote(s)`);
    try { achados.push(...await osvLote(lote)); } catch (e) {
      achados.push({ check: 'osv_indisponivel', categoria: 'dependencias', severidade: 'info', objeto: 'osv.dev', detalhe: `Consulta à base OSV falhou: ${e.message}` });
    }
  } else if (temPkg && !auditou && !lote.length) {
    achados.push({ check: 'deps_nao_auditadas', categoria: 'dependencias', severidade: 'info', objeto: 'package.json',
      detalhe: 'Não deu para auditar as dependências (sem package-lock/pnpm-lock ou sem rede). Gere um package-lock.json ou rode com rede.' });
  }
  return { achados };
}
