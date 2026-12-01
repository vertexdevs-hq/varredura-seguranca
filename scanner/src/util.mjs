import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join, relative, extname } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';

export const SEVERIDADES = ['critica', 'alta', 'media', 'baixa', 'info'];
export const ROTULO = { critica: 'CRÍTICA', alta: 'ALTA', media: 'MÉDIA', baixa: 'BAIXA', info: 'INFO' };

export function idAchado(check, objeto) {
  return createHash('sha1').update(`${check}::${objeto}`).digest('hex').slice(0, 10);
}

export function lerTexto(p) {
  try { return readFileSync(p, 'utf8'); } catch { return null; }
}

export function existe(p) { return existsSync(p); }

export function temComando(cmd) {
  const r = spawnSync('sh', ['-c', `command -v ${cmd}`], { encoding: 'utf8' });
  return r.status === 0 && r.stdout.trim().length > 0;
}

export function rodar(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts });
  return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '', error: r.error };
}

const IGNORAR_DIR = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.vercel', '.turbo', 'coverage',
  '.cache', 'relatorios-seguranca', '.varredura', 'vendor', '.output', '.svelte-kit', 'out']);

// Lista arquivos do repo. Prefere git ls-files (respeita .gitignore); cai para varredura de disco.
export function listarArquivos(raiz, extensoes = null, { incluirIgnorados = false } = {}) {
  let arquivos = [];
  if (!incluirIgnorados && existsSync(join(raiz, '.git'))) {
    const r = rodar('git', ['-C', raiz, 'ls-files', '-co', '--exclude-standard']);
    if (r.status === 0) arquivos = r.stdout.split('\n').filter(Boolean);
  }
  if (arquivos.length === 0) {
    const pilha = [''];
    while (pilha.length) {
      const rel = pilha.pop();
      let itens = [];
      try { itens = readdirSync(join(raiz, rel), { withFileTypes: true }); } catch { continue; }
      for (const it of itens) {
        const r = rel ? `${rel}/${it.name}` : it.name;
        if (it.isDirectory()) { if (!IGNORAR_DIR.has(it.name)) pilha.push(r); }
        else if (it.isFile()) arquivos.push(r);
      }
    }
  }
  arquivos = arquivos.filter((a) => !a.split('/').some((p) => IGNORAR_DIR.has(p)));
  if (extensoes) arquivos = arquivos.filter((a) => extensoes.includes(extname(a).toLowerCase()));
  return arquivos.filter((a) => {
    try { return statSync(join(raiz, a)).size < 2 * 1024 * 1024; } catch { return false; }
  });
}

export function linhaDe(texto, indice) {
  return texto.slice(0, indice).split('\n').length;
}

export function mascarar(s) {
  if (!s) return s;
  if (s.length <= 10) return s.slice(0, 2) + '…';
  return s.slice(0, 8) + '…' + `(${s.length} chars)`;
}

export function decodificarJwt(token) {
  try {
    const p = token.split('.')[1];
    return JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  } catch { return null; }
}

export async function buscar(url, opts = {}, timeoutMs = 15000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...opts, signal: ctrl.signal, headers: { 'user-agent': 'varredura-seguranca/1.0', ...(opts.headers || {}) } });
  } finally { clearTimeout(t); }
}

export function hoje() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export function agora() {
  return new Date().toISOString().replace('T', ' ').slice(0, 19);
}

export function rel(raiz, p) { return relative(raiz, p) || p; }

export function log(...a) { if (!process.env.VARREDURA_SILENCIO) console.error('[varredura]', ...a); }
