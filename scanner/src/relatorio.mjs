import { mkdirSync, writeFileSync, readdirSync, readFileSync, existsSync } from 'node:fs';
import { join, basename } from 'node:path';
import { SEVERIDADES, ROTULO, hoje, agora } from './util.mjs';

const EMOJI = { critica: '🔴', alta: '🟠', media: '🟡', baixa: '🔵', info: '⚪' };

function anterior(dir, dataAtual) {
  if (!existsSync(dir)) return null;
  const jsons = readdirSync(dir).filter((f) => /^\d{4}-\d{2}-\d{2}\.json$/.test(f) && !f.startsWith(dataAtual)).sort();
  if (!jsons.length) return null;
  try { return JSON.parse(readFileSync(join(dir, jsons[jsons.length - 1]), 'utf8')); } catch { return null; }
}

export function gerarRelatorio(cfg, resultado) {
  const data = hoje();
  const dir = join(cfg.raiz, cfg.saida);
  mkdirSync(dir, { recursive: true });
  const prev = anterior(dir, data);
  const idsPrev = new Set((prev?.achados || []).map((a) => a.id));
  const idsAtual = new Set(resultado.achados.map((a) => a.id));
  for (const a of resultado.achados) a.novo = prev ? !idsPrev.has(a.id) : false;
  const resolvidos = (prev?.achados || []).filter((a) => !idsAtual.has(a.id) && a.severidade !== 'info');
  const cont = Object.fromEntries(SEVERIDADES.map((s) => [s, resultado.achados.filter((a) => a.severidade === s).length]));

  const json = {
    versao: resultado.versao, projeto: basename(cfg.raiz), data, geradoEm: agora(),
    alvo: { supabase: cfg.supabaseUrl || null, app: cfg.appUrl || null, banco: resultado.modoBanco || null },
    contagem: cont, cobertura: resultado.cobertura,
    comparacao: prev ? { relatorioAnterior: prev.data, novos: resultado.achados.filter((a) => a.novo).length, resolvidos: resolvidos.map((a) => ({ id: a.id, titulo: a.titulo, severidade: a.severidade })) } : null,
    achados: resultado.achados,
  };
  const caminhoJson = join(dir, `${data}.json`);
  writeFileSync(caminhoJson, JSON.stringify(json, null, 2));

  const L = [];
  L.push(`# Varredura de segurança · ${json.projeto} · ${data}`, '');
  L.push(`Gerado em ${json.geradoEm} pela varredura-seguranca v${resultado.versao}. Somente leitura: nada foi alterado no banco nem no código.`, '');
  L.push('| Severidade | Qtde |', '|---|---|');
  for (const s of SEVERIDADES) L.push(`| ${EMOJI[s]} ${ROTULO[s]} | ${cont[s]} |`);
  L.push('');
  if (prev) {
    L.push(`**Comparado com ${prev.data}:** ${json.comparacao.novos} novo(s), ${resolvidos.length} resolvido(s).`, '');
    if (resolvidos.length) { L.push('Resolvidos desde a última varredura:'); for (const r of resolvidos) L.push(`- ✅ ${r.titulo}`); L.push(''); }
  }
  const veredito = cont.critica ? '🔴 **Há falha crítica explorável. Corrija hoje.**' : cont.alta ? '🟠 **Há falhas altas. Corrija esta semana.**' : '🟢 Nenhuma falha crítica ou alta encontrada nos módulos que rodaram.';
  L.push(veredito, '');
  L.push('## Cobertura', '', '| Módulo | Situação |', '|---|---|');
  for (const [m, s] of Object.entries(resultado.cobertura)) L.push(`| ${m} | ${s} |`);
  L.push('');

  const bloco = (a, i) => {
    L.push(`### ${i}. ${EMOJI[a.severidade]} [${ROTULO[a.severidade]}] ${a.titulo}${a.novo ? ' · NOVO' : ''}`, '');
    L.push(`- **ID:** \`${a.id}\` · **Categoria:** ${a.categoria} · **OWASP:** ${a.owasp} · **Objeto:** \`${a.objeto}\``);
    L.push(`- **O que é:** ${a.detalhe}`, '');
    L.push('**Exploit reproduzível**', '', '```bash', a.exploit, '```', '');
    L.push('**Correção sugerida**', '', '```sql', a.correcao, '```', '');
  };
  let i = 1;
  const prioridade = resultado.achados.filter((a) => a.severidade === 'critica' || a.severidade === 'alta');
  if (prioridade.length) { L.push('## Corrigir primeiro (crítica e alta)', ''); for (const a of prioridade) bloco(a, i++); }
  const medias = resultado.achados.filter((a) => a.severidade === 'media');
  if (medias.length) { L.push('## Média', ''); for (const a of medias) bloco(a, i++); }
  const resto = resultado.achados.filter((a) => a.severidade === 'baixa' || a.severidade === 'info');
  if (resto.length) {
    L.push('## Baixa e informativo', '', '| # | Sev. | Achado | Objeto | Correção |', '|---|---|---|---|---|');
    for (const a of resto) L.push(`| ${i++} | ${ROTULO[a.severidade]} | ${a.titulo.replace(/\|/g, '\\|')} | \`${a.objeto.replace(/\|/g, '\\|')}\` | ${a.correcao.split('\n')[0].replace(/\|/g, '\\|').slice(0, 140)} |`);
    L.push('');
  }
  L.push('---', 'Exploits usam só leitura (GET) ou SQL dentro de `begin … rollback`. Rode as provas de escrita apenas em homologação.',
    'Variáveis: `$SUPABASE_URL`, `$ANON_KEY` (pública), `$JWT_A` (token de um usuário de teste), `$APP_URL`.');
  const caminhoMd = join(dir, `${data}.md`);
  writeFileSync(caminhoMd, L.join('\n'));
  writeFileSync(join(dir, 'ULTIMO.md'), L.join('\n'));
  return { caminhoMd, caminhoJson, contagem: cont };
}
