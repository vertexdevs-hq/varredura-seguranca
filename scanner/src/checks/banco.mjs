// Banco: lints estáticos (sql/banco.sql) + provas dinâmicas por papel (anon e usuário logado),
// sempre em transação somente leitura. Prova de escrita só com VARREDURA_PROVA_ESCRITA=1 (rollback).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { consultarJson, comoPapel, lit, ident, modoBanco } from '../db.mjs';
import { rodar, log } from '../util.mjs';

const AQUI = dirname(fileURLToPath(import.meta.url));
const SQL_BANCO = readFileSync(join(AQUI, '..', '..', 'sql', 'banco.sql'), 'utf8');

const COL_PESSOAL = /^(e_?mail|phone|telefone|celular|whatsapp|cpf|cnpj|rg|nome|name|full_name|first_name|last_name|endereco|address|cep|zip|birth|nascimento|data_nascimento|salario|salary|valor|amount|card|cartao|token|senha|password|api_key|secret)/i;
const COL_TENANT = /^(org_id|organization_id|organisation_id|tenant_id|company_id|empresa_id|workspace_id|account_id|team_id|clinic_id|clinica_id|store_id|loja_id|cliente_id|client_id|business_id|agency_id|escola_id|school_id)$/i;
const COL_DONO = /^(user_id|owner_id|created_by|profile_id|author_id|usuario_id)$/i;

const SQL_INVENTARIO = `
with exposed as (
  select nspname from pg_namespace
  where nspname in ('public') or nspname = any(string_to_array(replace(coalesce(current_setting('pgrst.db_schemas', true), ''), ' ', ''), ','))
)
select coalesce(json_agg(t), '[]'::json)::jsonb as resultado from (
  select n.nspname as schema, c.relname as tabela, c.relkind as tipo, c.relrowsecurity as rls,
         has_table_privilege('anon', c.oid, 'select') as anon_sel,
         has_table_privilege('authenticated', c.oid, 'select') as auth_sel,
         (select json_agg(a.attname order by a.attnum) from pg_attribute a
           where a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped) as colunas
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname in (select nspname from exposed) and c.relkind in ('r','p','v','m')
    and not exists (select 1 from pg_depend d where d.objid = c.oid and d.deptype = 'e')
) t;`;

export async function checarBanco(cfg) {
  const achados = [];
  const evidencias = {};
  if (!modoBanco(cfg)) {
    return { achados, pulado: 'sem acesso ao banco (defina DATABASE_URL ou SUPABASE_ACCESS_TOKEN + SUPABASE_PROJECT_REF)' };
  }
  log('banco: lints estáticos');
  const estaticos = await consultarJson(cfg, SQL_BANCO);
  for (const a of estaticos || []) achados.push({ ...a, categoria: 'banco' });

  log('banco: inventário e provas por papel');
  const inv = (await consultarJson(cfg, SQL_INVENTARIO)) || [];
  const publicas = new Set(cfg.tabelasPublicas.map((s) => s.toLowerCase()));

  // 1. o que o anon (qualquer pessoa na internet, só com a anon key) consegue ler
  for (const t of inv.filter((x) => x.anon_sel)) {
    const nome = `${ident(t.schema)}.${ident(t.tabela)}`;
    let n = null;
    try {
      const r = await consultarJson(cfg, `${comoPapel('anon')} select json_build_object('n', count(*)) as resultado from (select 1 from ${nome} limit 1001) x;`);
      n = r?.n ?? null;
    } catch { n = null; }
    evidencias[`${t.schema}.${t.tabela}`] = { anon_linhas: n };
    if (!n || publicas.has(t.tabela.toLowerCase()) || publicas.has(`${t.schema}.${t.tabela}`.toLowerCase())) continue;
    const pessoais = (t.colunas || []).filter((c) => COL_PESSOAL.test(c));
    achados.push({
      check: 'anon_le_dados', categoria: 'banco',
      severidade: pessoais.length ? 'critica' : 'media',
      objeto: `${t.schema}.${t.tabela}`, schema: t.schema, tabela: t.tabela,
      detalhe: `PROVADO: sem login, a anon key lê ${n >= 1001 ? 'mais de 1000' : n} linha(s).` +
        (pessoais.length ? ` Colunas pessoais/sensíveis expostas: ${pessoais.join(', ')}.` : ' Se a tabela é conteúdo público, declare em VARREDURA_TABELAS_PUBLICAS.'),
    });
  }

  // 2. isolamento entre clientes: um usuário logado enxergando dado de outro usuário/tenant
  let usuarios = [cfg.usuarioA, cfg.usuarioB].filter(Boolean);
  if (usuarios.length < 2) {
    try {
      const r = await consultarJson(cfg, `select coalesce(json_agg(id), '[]'::json)::jsonb as resultado from (select id from auth.users order by created_at desc nulls last limit 2) u;`);
      usuarios = (r || []).map(String);
    } catch { usuarios = []; }
  }
  if (usuarios.length >= 2) {
    const [A, B] = usuarios;
    for (const t of inv.filter((x) => x.auth_sel)) {
      const cols = t.colunas || [];
      const tenant = cols.find((c) => COL_TENANT.test(c));
      const dono = cols.find((c) => COL_DONO.test(c)) || (t.tabela.match(/^(profiles|perfis|users|usuarios)$/i) && cols.includes('id') ? 'id' : null);
      if (!tenant && !dono) continue;
      if (publicas.has(t.tabela.toLowerCase())) continue;
      const nome = `${ident(t.schema)}.${ident(t.tabela)}`;
      const partes = [`'n', count(*)`];
      if (tenant) partes.push(`'tenants', count(distinct ${ident(tenant)})`);
      if (dono) partes.push(`'de_outro', count(*) filter (where ${ident(dono)}::text = ${lit(B)})`);
      let r = null;
      try {
        r = await consultarJson(cfg, `${comoPapel('authenticated', A)} select json_build_object(${partes.join(', ')}) as resultado from (select * from ${nome} limit 5000) x;`);
      } catch { continue; }
      evidencias[`${t.schema}.${t.tabela}`] = { ...(evidencias[`${t.schema}.${t.tabela}`] || {}), usuario_A: r };
      if (tenant && r?.tenants > 1) {
        achados.push({
          check: 'vazamento_entre_tenants', categoria: 'banco', severidade: 'critica',
          objeto: `${t.schema}.${t.tabela}`, schema: t.schema, tabela: t.tabela, coluna: tenant,
          detalhe: `PROVADO: logado como o usuário ${A}, a consulta devolve linhas de ${r.tenants} valores diferentes de ${tenant} (${r.n} linhas). Um cliente enxerga dado de outro.`,
          usuarioA: A, usuarioB: B,
        });
      } else if (dono && r?.de_outro > 0) {
        achados.push({
          check: 'le_dado_de_outro_usuario', categoria: 'banco', severidade: tenant ? 'alta' : 'alta',
          objeto: `${t.schema}.${t.tabela}`, schema: t.schema, tabela: t.tabela, coluna: dono,
          detalhe: `PROVADO: logado como ${A}, o usuário lê ${r.de_outro} linha(s) cujo ${dono} é de outro usuário (${B}). Confirme se é intencional (ex.: perfil público).`,
          usuarioA: A, usuarioB: B,
        });
      }
    }
  } else {
    achados.push({
      check: 'sem_usuarios_teste', categoria: 'banco', severidade: 'info', objeto: 'auth.users',
      detalhe: 'Menos de 2 usuários em auth.users: a prova de isolamento entre clientes não rodou. Defina VARREDURA_USUARIO_TESTE_A e _B (UUIDs de contas de teste).',
    });
  }

  // 3. prova de escrita (opcional, só psql, só em homologação): o usuário consegue mudar a própria coluna de poder?
  if (cfg.provaEscrita && modoBanco(cfg) === 'psql' && usuarios.length) {
    const A = usuarios[0];
    for (const f of achados.filter((x) => x.check === 'escalada_coluna_poder')) {
      const t = inv.find((x) => x.schema === f.schema && x.tabela === f.tabela);
      const chave = (t?.colunas || []).find((c) => COL_DONO.test(c)) || ((t?.colunas || []).includes('id') ? 'id' : null);
      if (!chave) continue;
      const sql = `begin; ${comoPapel('authenticated', A)} update ${ident(f.schema)}.${ident(f.tabela)} set ${ident(f.coluna)} = ${ident(f.coluna)} where ${ident(chave)}::text = ${lit(A)}; rollback;`;
      const r = rodar('psql', [cfg.databaseUrl, '-X', '-q', '-c', sql], { env: { ...process.env, PGCONNECT_TIMEOUT: '15' } });
      const out = (r.stdout + r.stderr).trim();
      if (r.status === 0 && !/ERROR/.test(out)) f.detalhe += ` PROVADO (escrita com rollback): o UPDATE da coluna ${f.coluna} pelo próprio usuário foi aceito.`;
    }
  }

  return { achados, evidencias, usuariosTeste: usuarios.slice(0, 2) };
}
