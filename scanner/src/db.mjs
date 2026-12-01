// Acesso ao banco, sempre SOMENTE LEITURA. Dois caminhos:
//  1. DATABASE_URL + psql  (de preferência um papel só-leitura; ver README)
//  2. Supabase Management API (SUPABASE_ACCESS_TOKEN + SUPABASE_PROJECT_REF), com read_only=true
import { rodar, temComando, buscar } from './util.mjs';

export function modoBanco(cfg) {
  if (cfg.databaseUrl && temComando('psql')) return 'psql';
  if (cfg.accessToken && cfg.ref) return 'api';
  return null;
}

// Executa SQL e devolve o JSON da coluna "resultado" da ÚLTIMA linha.
// Vários comandos numa string viram uma única transação implícita, o que permite
// set_config(..., true) antes da consulta (simulação de papel), sem nada persistir.
export async function consultarJson(cfg, sql) {
  const modo = modoBanco(cfg);
  if (modo === 'psql') {
    const r = rodar('psql', [cfg.databaseUrl, '-X', '-q', '-t', '-A', '-v', 'ON_ERROR_STOP=1', '-c', sql], {
      env: { ...process.env, PGOPTIONS: `${process.env.PGOPTIONS || ''} -c default_transaction_read_only=on -c statement_timeout=60000`.trim(), PGCONNECT_TIMEOUT: '15' },
    });
    if (r.status !== 0) throw new Error((r.stderr || r.stdout || 'psql falhou').trim().split('\n').slice(-3).join(' | '));
    const linhas = r.stdout.split('\n').map((l) => l.trim()).filter(Boolean);
    const ultima = linhas[linhas.length - 1];
    return ultima ? JSON.parse(ultima) : null;
  }
  if (modo === 'api') {
    const resp = await buscar(`https://api.supabase.com/v1/projects/${cfg.ref}/database/query`, {
      method: 'POST',
      headers: { authorization: `Bearer ${cfg.accessToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ query: sql, read_only: true }),
    }, 90000);
    const txt = await resp.text();
    if (!resp.ok) throw new Error(`Management API ${resp.status}: ${txt.slice(0, 300)}`);
    const linhas = JSON.parse(txt);
    if (!Array.isArray(linhas) || linhas.length === 0) return null;
    const v = linhas[linhas.length - 1].resultado;
    return typeof v === 'string' ? JSON.parse(v) : v;
  }
  throw new Error('sem acesso ao banco: defina DATABASE_URL (com psql) ou SUPABASE_ACCESS_TOKEN + SUPABASE_PROJECT_REF');
}

// Texto livre (para o comando `varredura sql`, usado pelos agentes). Também só leitura.
export async function consultarTexto(cfg, sql) {
  const modo = modoBanco(cfg);
  if (modo === 'psql') {
    const r = rodar('psql', [cfg.databaseUrl, '-X', '-v', 'ON_ERROR_STOP=1', '-c', sql], {
      env: { ...process.env, PGOPTIONS: '-c default_transaction_read_only=on -c statement_timeout=60000', PGCONNECT_TIMEOUT: '15' },
    });
    return (r.stdout + r.stderr).trim();
  }
  if (modo === 'api') {
    const resp = await buscar(`https://api.supabase.com/v1/projects/${cfg.ref}/database/query`, {
      method: 'POST',
      headers: { authorization: `Bearer ${cfg.accessToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ query: sql, read_only: true }),
    }, 90000);
    return JSON.stringify(JSON.parse(await resp.text()), null, 2);
  }
  throw new Error('sem acesso ao banco');
}

export async function managementGet(cfg, caminho) {
  if (!cfg.accessToken || !cfg.ref) return null;
  const resp = await buscar(`https://api.supabase.com/v1/projects/${cfg.ref}${caminho}`, {
    headers: { authorization: `Bearer ${cfg.accessToken}` },
  });
  if (!resp.ok) return null;
  return resp.json();
}

export const lit = (s) => `'${String(s).replace(/'/g, "''")}'`;
export const ident = (s) => `"${String(s).replace(/"/g, '""')}"`;

// Prefixo que faz o resto da transação rodar como um papel da API (igual ao PostgREST).
export function comoPapel(papel, sub = null) {
  const claims = sub ? { sub, role: papel, aud: papel } : { role: papel };
  return `select set_config('role', ${lit(papel)}, true), set_config('request.jwt.claims', ${lit(JSON.stringify(claims))}, true), ` +
    `set_config('request.jwt.claim.sub', ${lit(sub || '')}, true), set_config('request.jwt.claim.role', ${lit(papel)}, true), ` +
    `set_config('statement_timeout', '8000', true);`;
}
