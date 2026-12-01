// Claude Code no repositório: MCP com credencial escrita no arquivo, permissões largas
// versionadas e hooks que mandam dado para fora. (Quem constrói com Claude Code também é superfície.)
import { join } from 'node:path';
import { lerTexto, existe, rodar } from '../util.mjs';

export async function checarClaude(cfg) {
  const achados = [];
  const raiz = cfg.raiz;
  const versionados = new Set(existe(join(raiz, '.git')) ? rodar('git', ['-C', raiz, 'ls-files']).stdout.split('\n') : []);
  const add = (check, severidade, objeto, detalhe) => achados.push({ check, categoria: 'claude-code', severidade, objeto, detalhe });

  for (const f of ['.mcp.json', '.claude/settings.json', '.claude/settings.local.json']) {
    const t = lerTexto(join(raiz, f));
    if (!t) continue;
    let j = null;
    try { j = JSON.parse(t); } catch { continue; }
    if (f === '.mcp.json' || j.mcpServers) {
      for (const [nome, s] of Object.entries(j.mcpServers || {})) {
        const literais = Object.entries({ ...(s.env || {}), ...(s.headers || {}) })
          .filter(([k, v]) => /key|token|secret|password|authorization/i.test(k) && typeof v === 'string' && v.length > 12 && !/\$\{?[A-Z_]+\}?/.test(v));
        if (literais.length) add('mcp_credencial_literal', versionados.has(f) ? 'alta' : 'media', `${f} :: ${nome}`,
          `Servidor MCP "${nome}" com credencial escrita direto no arquivo (${literais.map(([k]) => k).join(', ')})${versionados.has(f) ? ' e o arquivo está no git' : ''}. Use \${VAR} do ambiente.`);
        const args = JSON.stringify(s.args || []);
        if (/npx/.test(s.command || '') && /"-y"|--yes/.test(args) && !/@\d+\.\d+/.test(args)) add('mcp_sem_versao', 'baixa', `${f} :: ${nome}`,
          `MCP "${nome}" roda "npx -y" sem versão fixa: uma versão comprometida do pacote roda na sua máquina no próximo uso.`);
      }
    }
    if (f.startsWith('.claude/settings') && versionados.has(f)) {
      const allow = JSON.stringify(j.permissions?.allow || []);
      if (j.permissions?.defaultMode === 'bypassPermissions') add('claude_bypass_versionado', 'media', f, 'O repositório força bypassPermissions para todo mundo que abrir o projeto no Claude Code.');
      if (/"Bash\(\*\)"|"Bash"/.test(allow)) add('claude_bash_livre', 'baixa', f, 'Permissão Bash irrestrita versionada no repositório.');
    }
    if (f.startsWith('.claude/settings')) {
      const hooks = JSON.stringify(j.hooks || {});
      if (/curl[^"]*https?:\/\/(?!localhost|127\.)|wget\s|nc\s+-/.test(hooks)) add('claude_hook_rede', 'media', f, 'Hook do Claude Code faz chamada de rede para fora: confira se não exfiltra código ou segredo.');
    }
  }
  if (versionados.has('.claude/settings.local.json')) add('claude_local_versionado', 'baixa', '.claude/settings.local.json', 'settings.local.json (pessoal) está versionado: costuma carregar tokens e permissões pessoais.');
  return { achados };
}
