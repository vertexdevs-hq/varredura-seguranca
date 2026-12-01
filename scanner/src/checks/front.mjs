// OWASP Top 10 no front em React (Vite/Lovable/Next). Num app Supabase o navegador fala direto
// com o banco, então a fronteira real é o RLS: aqui procuramos o que o FRONT piora (XSS que rouba
// a sessão, redirect aberto, injeção em filtro PostgREST, chave privilegiada no cliente, gate só visual).
import { join } from 'node:path';
import { listarArquivos, lerTexto, linhaDe } from '../util.mjs';

const REGRAS = [
  { check: 'xss_dangerously', sev: 'alta', owasp: 'A03 Injeção (XSS)', re: /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!['"`][^${}]*['"`]\s*\}\})/g,
    sem: /DOMPurify|sanitize|purify|xss\(|sanitizeHtml/i, msg: 'dangerouslySetInnerHTML com conteúdo dinâmico e sem DOMPurify no arquivo: XSS rouba a sessão do Supabase guardada no localStorage.' },
  { check: 'xss_innerhtml', sev: 'alta', owasp: 'A03 Injeção (XSS)', re: /\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(/g,
    sem: /DOMPurify|sanitize/i, msg: 'Escrita direta de HTML no DOM sem sanitização.' },
  { check: 'markdown_html_cru', sev: 'media', owasp: 'A03 Injeção (XSS)', re: /rehype-raw|allowDangerousHtml\s*:\s*true|html\s*:\s*true/g,
    sem: /rehype-sanitize|DOMPurify/i, msg: 'Renderizador de Markdown com HTML cru habilitado e sem sanitize.' },
  { check: 'eval', sev: 'media', owasp: 'A03 Injeção', re: /\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*['"`]|setInterval\s*\(\s*['"`]/g,
    msg: 'eval/new Function/setTimeout com string: execução de código se a entrada vier do usuário.' },
  { check: 'postgrest_injecao_filtro', sev: 'media', owasp: 'A03 Injeção', re: /\.(or|filter|not|textSearch|match)\s*\(\s*`[^`]*\$\{/g,
    msg: 'Filtro PostgREST montado com template string (.or(`...${x}`)): o usuário injeta condições extras (ex.: ",user_id.neq.0") e amplia a consulta.' },
  { check: 'redirect_aberto', sev: 'media', owasp: 'A01 Controle de acesso', re: /(window\.)?location(\.href)?\s*=\s*[^;\n]*(searchParams|params|query|redirect|next|returnTo|return_to|callbackUrl)|navigate\(\s*(searchParams|params)\.get\(/g,
    sem: /startsWith\(\s*['"]\/['"]\s*\)|new URL\([^)]*\)\.origin\s*===|allowlist|whitelist|permitidos/i, msg: 'Redirect para URL vinda da query string sem validar destino (open redirect, phishing com o domínio do app).' },
  { check: 'href_javascript', sev: 'baixa', owasp: 'A03 Injeção (XSS)', re: /href=\{\s*[a-zA-Z_.]*(url|link|href|site|website)\s*\}/gi,
    sem: /^https?:|startsWith\(['"]http|safeUrl|sanitizeUrl/i, msg: 'href recebe URL dinâmica: "javascript:alert()" vindo do banco vira XSS ao clicar. Valide o esquema (http/https).' },
  { check: 'postmessage_sem_origem', sev: 'media', owasp: 'A01 Controle de acesso', re: /addEventListener\(\s*['"]message['"]/g,
    sem: /\.origin\s*(!==|===|!=|==)|allowedOrigins|origensPermitidas/i, msg: 'Listener de postMessage sem checar event.origin: qualquer site que abra o app manda comandos.' },
  { check: 'chave_privilegiada_no_cliente', sev: 'critica', owasp: 'A02/A07 Falha de autenticação', re: /createClient\s*\([^)]*(SERVICE_ROLE|service_role|SECRET|sb_secret)/g,
    msg: 'createClient do Supabase com a service role no código do front: ignora todo o RLS para quem abrir o DevTools.' },
  { check: 'gate_so_visual', sev: 'info', owasp: 'A01 Controle de acesso', re: /(role|perfil|papel|user_?type|isAdmin|is_admin)\s*===?\s*['"](admin|owner|superadmin|gestor)['"]/g,
    msg: 'Permissão de admin checada no front. É só visual: confirme que o RLS/edge function também barra (a varredura do banco mostra se barra).' },
  { check: 'segredo_em_log', sev: 'baixa', owasp: 'A09 Falha de log', re: /console\.(log|info|debug)\s*\([^)]*(token|password|senha|secret|access_token|session)/gi,
    msg: 'console.log com token/senha/sessão: aparece no console de qualquer um e em ferramentas de log.' },
  { check: 'random_inseguro', sev: 'baixa', owasp: 'A02 Falha criptográfica', re: /Math\.random\(\)[^;\n]{0,60}(token|code|codigo|senha|password|secret|otp|invite|convite)/gi,
    msg: 'Math.random() para gerar token/código: previsível. Use crypto.getRandomValues / crypto.randomUUID.' },
  { check: 'http_sem_tls', sev: 'baixa', owasp: 'A02 Falha criptográfica', re: /fetch\s*\(\s*['"`]http:\/\/(?!localhost|127\.0\.0\.1)/g,
    msg: 'Chamada para http:// sem TLS.' },
  { check: 'iframe_srcdoc', sev: 'media', owasp: 'A03 Injeção (XSS)', re: /srcDoc=\{/g, sem: /sandbox=/, msg: 'iframe com srcDoc dinâmico e sem sandbox.' },
];

export async function checarFront(cfg) {
  const achados = [];
  const raiz = cfg.raiz;
  const arquivos = listarArquivos(raiz, ['.ts', '.tsx', '.js', '.jsx', '.vue', '.svelte'])
    .filter((a) => !a.startsWith('supabase/functions/') && !/\.(test|spec)\.|__tests__|\.d\.ts$|vite\.config|tailwind\.config|eslint/.test(a));
  for (const a of arquivos) {
    const t = lerTexto(join(raiz, a));
    if (!t) continue;
    for (const r of REGRAS) {
      if (r.sem && r.sem.test(t)) continue;
      r.re.lastIndex = 0;
      const m = r.re.exec(t);
      if (!m) continue;
      let n = 1; while (r.re.exec(t)) n++;
      achados.push({ check: r.check, categoria: 'front', severidade: r.sev, owasp: r.owasp,
        objeto: `${a}:${linhaDe(t, m.index)}`, detalhe: `${r.msg}${n > 1 ? ` (${n} ocorrências no arquivo)` : ''}`, arquivo: a });
    }
  }
  // agrupa "gate_so_visual" (pode ser dezenas) num achado só
  const gates = achados.filter((x) => x.check === 'gate_so_visual');
  const resto = achados.filter((x) => x.check !== 'gate_so_visual');
  if (gates.length) resto.push({ ...gates[0], objeto: `${gates.length} arquivo(s)`, detalhe: `${gates[0].detalhe} Arquivos: ${gates.slice(0, 8).map((g) => g.objeto).join(', ')}${gates.length > 8 ? '…' : ''}.` });
  return { achados: resto, arquivos: arquivos.length };
}
