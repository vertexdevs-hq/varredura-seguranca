import { readFileSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

// Lê .varredura.env (ou o arquivo de --config) do projeto. Variáveis de ambiente já setadas vencem.
export function carregarConfig(raiz, arquivo) {
  const caminho = arquivo ? resolve(arquivo) : join(raiz, '.varredura.env');
  const arq = {};
  if (existsSync(caminho)) {
    for (const linha of readFileSync(caminho, 'utf8').split('\n')) {
      const m = linha.match(/^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
      if (!m) continue;
      let v = m[2].trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
      arq[m[1]] = v;
    }
  }
  const g = (k, padrao = '') => process.env[k] ?? arq[k] ?? padrao;
  let url = g('SUPABASE_URL').replace(/\/$/, '');
  let ref = g('SUPABASE_PROJECT_REF');
  if (!ref && url) { const m = url.match(/https:\/\/([a-z0-9]{20})\.supabase\.co/); if (m) ref = m[1]; }
  if (!url && ref) url = `https://${ref}.supabase.co`;
  const lista = (k) => g(k).split(',').map((s) => s.trim()).filter(Boolean);
  return {
    raiz,
    arquivoConfig: existsSync(caminho) ? caminho : null,
    supabaseUrl: url,
    ref,
    anonKey: g('SUPABASE_ANON_KEY') || g('SUPABASE_PUBLISHABLE_KEY'),
    accessToken: g('SUPABASE_ACCESS_TOKEN'),
    databaseUrl: g('DATABASE_URL'),
    appUrl: g('APP_URL').replace(/\/$/, ''),
    tabelasPublicas: lista('VARREDURA_TABELAS_PUBLICAS'),
    usuarioA: g('VARREDURA_USUARIO_TESTE_A'),
    usuarioB: g('VARREDURA_USUARIO_TESTE_B'),
    provaEscrita: g('VARREDURA_PROVA_ESCRITA') === '1',
    saida: g('VARREDURA_SAIDA', 'relatorios-seguranca'),
    ignorar: lista('VARREDURA_IGNORAR'),
    rede: g('VARREDURA_SEM_REDE') !== '1',
  };
}
