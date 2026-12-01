-- =============================================================================
-- Varredura de segurança do banco (Supabase / Postgres). SOMENTE LEITURA.
-- Devolve UMA linha: um array JSON de achados.
-- Campos: check, severidade (critica|alta|media|baixa|info), objeto, detalhe,
--         schema, tabela, funcao, coluna (para o gerador de exploit/correção).
-- Base: auditoria de segurança de migração Lovable→Supabase + lints de segurança do
-- supabase/splinter (Apache-2.0), reescritos e ampliados.
-- =============================================================================
with exposed as (
  select n.oid, n.nspname from pg_namespace n
  where n.nspname in ('public', 'graphql_public')
     or n.nspname = any(string_to_array(replace(coalesce(current_setting('pgrst.db_schemas', true), ''), ' ', ''), ','))
),
tbl as (
  select c.oid, n.nspname, c.relname, c.relkind, c.relrowsecurity rls, c.relforcerowsecurity force_rls,
         has_table_privilege('anon', c.oid, 'select') anon_sel,
         has_table_privilege('anon', c.oid, 'insert') anon_ins,
         has_table_privilege('anon', c.oid, 'update') anon_upd,
         has_table_privilege('anon', c.oid, 'delete') anon_del,
         has_table_privilege('authenticated', c.oid, 'select') auth_sel,
         has_table_privilege('authenticated', c.oid, 'insert') auth_ins,
         has_table_privilege('authenticated', c.oid, 'update') auth_upd,
         has_table_privilege('authenticated', c.oid, 'delete') auth_del
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname in (select nspname from exposed) and c.relkind in ('r','p','v','m','f')
    and not exists (select 1 from pg_depend d where d.objid = c.oid and d.deptype = 'e')
),
pol as (
  select p.schemaname, p.tablename, p.policyname, p.cmd, p.roles,
         coalesce(p.qual, '') qual, coalesce(p.with_check, '') wc, p.permissive
  from pg_policies p
  where p.schemaname in (select nspname from exposed) or p.schemaname = 'storage'
),
-- colunas que dão poder ao usuário (escalada de privilégio se ele mesmo puder escrever)
priv_col as (
  select t.oid, t.nspname, t.relname, a.attname
  from tbl t join pg_attribute a on a.attrelid = t.oid and a.attnum > 0 and not a.attisdropped
  where t.relkind in ('r','p')
    and a.attname ~* '^(role|roles|user_role|app_role|is_admin|admin|is_superuser|is_staff|superuser|permission|permissions|scopes|plan|plano|tier|subscription_(tier|status|plan)|credits|creditos|balance|saldo|is_verified|verified|approved|aprovado|papel|perfil|cargo|nivel|access_level|is_owner|owner)$'
),
-- colunas de tenant (isolamento multi-cliente)
tenant_col as (
  select t.oid, t.nspname, t.relname, a.attname
  from tbl t join pg_attribute a on a.attrelid = t.oid and a.attnum > 0 and not a.attisdropped
  where t.relkind in ('r','p') and t.rls
    and a.attname ~* '^(org_id|organization_id|organisation_id|tenant_id|company_id|empresa_id|workspace_id|account_id|team_id|clinic_id|clinica_id|store_id|loja_id|cliente_id|client_id|business_id|agency_id|escola_id|school_id)$'
),
achados as (

-- 1. tabela exposta SEM RLS com privilégio para anon/authenticated
select case when anon_sel or anon_ins or anon_upd or anon_del then 'critica' else 'alta' end severidade,
       'tabela_sem_rls' "check", nspname || '.' || relname objeto,
       format('RLS desligado. anon: select=%s insert=%s update=%s delete=%s. authenticated: select=%s insert=%s update=%s delete=%s.',
              anon_sel, anon_ins, anon_upd, anon_del, auth_sel, auth_ins, auth_upd, auth_del) detalhe,
       nspname "schema", relname tabela, null::text funcao, null::text coluna
from tbl where relkind in ('r','p') and not rls
  and (anon_sel or anon_ins or anon_upd or anon_del or auth_sel or auth_ins or auth_upd or auth_del)

union all
-- 2. policy existe mas RLS está desligado (splinter: policy_exists_rls_disabled)
select 'alta', 'policy_com_rls_desligado', t.nspname || '.' || t.relname,
       'Há policies escritas, mas o RLS da tabela está desligado: as policies não valem nada.',
       t.nspname, t.relname, null, null
from tbl t where t.relkind in ('r','p') and not t.rls
  and exists (select 1 from pg_policies p where p.schemaname = t.nspname and p.tablename = t.relname)

union all
-- 3. RLS ligado sem policy (nega tudo: bug funcional, não brecha)
select 'info', 'rls_sem_policy', t.nspname || '.' || t.relname,
       'RLS ligado e nenhuma policy: só service_role enxerga. Confirme se é intencional.',
       t.nspname, t.relname, null, null
from tbl t where t.relkind in ('r','p') and t.rls
  and not exists (select 1 from pg_policies p where p.schemaname = t.nspname and p.tablename = t.relname)

union all
-- 4. policy permissiva USING/CHECK (true) para anon/public
select case when cmd in ('INSERT','UPDATE','DELETE','ALL') then 'critica' else 'alta' end,
       'policy_true_anon', schemaname || '.' || tablename || ' :: ' || policyname,
       format('cmd=%s roles=%s using=(%s) check=(%s): qualquer pessoa, sem login, %s.',
              cmd, array_to_string(roles, ','), qual, wc,
              case when cmd = 'SELECT' then 'lê todas as linhas' else 'escreve em qualquer linha' end),
       schemaname, tablename, null, null
from pol
where permissive = 'PERMISSIVE' and schemaname <> 'storage'
  and (roles && array['anon','public']::name[])
  and (lower(replace(qual, ' ', '')) in ('true', '(true)') or lower(replace(wc, ' ', '')) in ('true', '(true)'))

union all
-- 5. authenticated com USING (true) em escrita: qualquer usuário logado mexe no dado de outro
select 'alta', 'policy_true_authenticated', schemaname || '.' || tablename || ' :: ' || policyname,
       format('cmd=%s para authenticated com using=(%s) check=(%s): todo usuário logado altera linha de outro usuário/tenant.', cmd, qual, wc),
       schemaname, tablename, null, null
from pol
where permissive = 'PERMISSIVE' and schemaname <> 'storage' and roles && array['authenticated']::name[]
  and cmd in ('UPDATE','DELETE','ALL','INSERT')
  and (lower(replace(qual, ' ', '')) in ('true', '(true)') or (cmd = 'INSERT' and lower(replace(wc, ' ', '')) in ('true', '(true)')))

union all
-- 6. WITH CHECK (true) em UPDATE/INSERT: o valor novo da linha não é validado
-- (sem WITH CHECK o Postgres reaplica o USING, então o furo real é o CHECK explícito "true")
select 'alta', 'check_true', schemaname || '.' || tablename || ' :: ' || policyname,
       format('cmd=%s roles=%s using=(%s) check=(true): o usuário grava qualquer valor, inclusive user_id/tenant_id de outro.', cmd, array_to_string(roles, ','), qual),
       schemaname, tablename, null, null
from pol where schemaname <> 'storage' and cmd in ('UPDATE','ALL','INSERT')
  and lower(replace(wc, ' ', '')) in ('true','(true)')
  and lower(replace(qual, ' ', '')) not in ('true','(true)')
  and not (roles && array['anon','public']::name[])

union all
-- 7. INSERT sem amarrar o dono
select 'alta', 'insert_sem_dono', schemaname || '.' || tablename || ' :: ' || policyname,
       format('INSERT para %s com check=(%s): não amarra auth.uid() ao dono. Usuário cria linha em nome de outro.', array_to_string(roles, ','), coalesce(nullif(wc, ''), 'vazio = aceita qualquer linha')),
       schemaname, tablename, null, null
from pol where schemaname <> 'storage' and cmd = 'INSERT' and roles && array['authenticated','public']::name[]
  and (wc = '' or wc !~* 'auth\.uid\(\)|auth\.jwt\(\)|current_setting|has_role|is_admin|is_member|tenant|org')
  and lower(replace(wc, ' ', '')) not in ('true','(true)')

union all
-- 8. policy confia em user_metadata (o usuário edita com auth.updateUser) — splinter: rls_references_user_metadata
select 'critica', 'policy_user_metadata', schemaname || '.' || tablename || ' :: ' || policyname,
       'A policy lê user_metadata/raw_user_meta_data, que o próprio usuário altera pelo SDK. Qualquer um vira admin/troca de tenant.',
       schemaname, tablename, null, null
from pol where (qual || wc) ~* 'user_metadata|raw_user_meta_data'

union all
-- 9. ESCALADA: coluna de poder atualizável pelo próprio usuário
select 'critica', 'escalada_coluna_poder', pc.nspname || '.' || pc.relname || '.' || pc.attname,
       format('authenticated tem UPDATE na coluna "%s" e a policy de UPDATE (%s) não trava essa coluna. O usuário edita o próprio registro e se dá mais poder.',
              pc.attname, (select string_agg(p.policyname, ', ') from pol p where p.schemaname = pc.nspname and p.tablename = pc.relname and p.cmd in ('UPDATE','ALL'))),
       pc.nspname, pc.relname, null, pc.attname
from priv_col pc join tbl t on t.oid = pc.oid
where has_column_privilege('authenticated', pc.oid, pc.attname, 'update')
  and (not t.rls or exists (
        select 1 from pol p where p.schemaname = pc.nspname and p.tablename = pc.relname
          and p.cmd in ('UPDATE','ALL') and p.roles && array['authenticated','public']::name[]
          and (p.qual || p.wc) !~* ('has_role|is_admin|is_super|service_role|' || pc.attname)))

union all
-- 10. ESCALADA: tabela de papéis/membros com INSERT liberado ao próprio usuário
select 'critica', 'escalada_tabela_papeis', t.nspname || '.' || t.relname || ' :: ' || p.policyname,
       format('Tabela de papéis/permissões com INSERT/UPDATE para authenticated e check=(%s). O usuário se insere como admin ou entra em outro tenant.', p.wc || ' ' || p.qual),
       t.nspname, t.relname, null, null
from tbl t join pol p on p.schemaname = t.nspname and p.tablename = t.relname
where t.relkind in ('r','p') and t.relname ~* '(role|papel|permiss|member|membro|admin|acl|grant|team_user|org_user|user_org|usuario_empresa)'
  and p.cmd in ('INSERT','UPDATE','ALL') and p.roles && array['authenticated','public']::name[]
  and (p.qual || p.wc) !~* 'has_role|is_admin|is_owner|is_super|service_role|invite|convite'

union all
-- 11. ISOLAMENTO: tabela com coluna de tenant cuja policy de leitura não filtra o tenant
select 'alta', 'tenant_nao_filtrado', tc.nspname || '.' || tc.relname || ' :: ' || p.policyname,
       format('A tabela tem a coluna de tenant "%s", mas a policy %s (using=%s) não usa essa coluna nem uma função de pertencimento. Um cliente pode ver dado de outro.', tc.attname, p.cmd, p.qual),
       tc.nspname, tc.relname, null, tc.attname
from tenant_col tc join pol p on p.schemaname = tc.nspname and p.tablename = tc.relname
where p.cmd in ('SELECT','ALL','UPDATE','DELETE') and p.roles && array['authenticated','public','anon']::name[]
  and not (lower(replace(p.qual, ' ', '')) in ('true','(true)') and p.roles && array['anon','public']::name[])
  and p.qual !~* (tc.attname || '|member|membro|tenant|org|empresa|workspace|has_role|is_admin|belongs|pertence')
  and p.qual !~* '(auth\.uid\(\)\s*\)?\s*=\s*\(?\s*(user_id|owner_id|created_by|profile_id|id)\M)|((user_id|owner_id|created_by|profile_id)\s*=\s*\(?\s*(select\s+)?auth\.uid)'

union all
-- 12. SECURITY DEFINER executável por anon/authenticated (fura RLS)
select case when p.prosrc ~* 'auth\.uid\(\)|auth\.jwt\(\)|request\.jwt|has_role|is_admin'
              then (case when has_function_privilege('anon', p.oid, 'execute') then 'media' else 'baixa' end)
            when has_function_privilege('anon', p.oid, 'execute') then 'alta' else 'media' end,
       'security_definer_exposta', n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
       format('SECURITY DEFINER roda como %s e ignora RLS. Executável por anon=%s authenticated=%s. search_path fixo=%s. Confere identidade no corpo=%s.',
              pg_get_userbyid(p.proowner), has_function_privilege('anon', p.oid, 'execute'),
              has_function_privilege('authenticated', p.oid, 'execute'),
              coalesce(array_to_string(p.proconfig, ',') ~ 'search_path', false),
              p.prosrc ~* 'auth\.uid\(\)|auth\.jwt\(\)|request\.jwt|has_role|is_admin'),
       n.nspname, null, p.proname, null
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where p.prosecdef and n.nspname in (select nspname from exposed)
  and (has_function_privilege('anon', p.oid, 'execute') or has_function_privilege('authenticated', p.oid, 'execute'))
  and not exists (select 1 from pg_depend d where d.objid = p.oid and d.deptype = 'e')
  and p.prorettype <> 'trigger'::regtype

union all
-- 13. função sem search_path fixo (splinter: function_search_path_mutable)
select case when p.prosecdef then 'media' else 'baixa' end, 'funcao_sem_search_path', n.nspname || '.' || p.proname,
       'Função sem SET search_path: um objeto homônimo em outro schema pode ser executado no lugar (sequestro).',
       n.nspname, null, p.proname, null
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname in (select nspname from exposed) and p.prokind = 'f'
  and not coalesce(array_to_string(p.proconfig, ',') ~ 'search_path', false)
  and not exists (select 1 from pg_depend d where d.objid = p.oid and d.deptype = 'e')
  and p.prolang <> (select oid from pg_language where lanname = 'internal')

union all
-- 14. view sem security_invoker (splinter: security_definer_view) — ignora o RLS de baixo
select case when anon_sel then 'critica' else 'alta' end, 'view_fura_rls', nspname || '.' || relname,
       format('View roda com os privilégios do dono (sem security_invoker) e ignora o RLS das tabelas de baixo. anon lê=%s, authenticated lê=%s.', anon_sel, auth_sel),
       nspname, relname, null, null
from tbl t
where relkind = 'v' and (anon_sel or auth_sel)
  and not coalesce((select array_to_string(c.reloptions, ',') ~* 'security_invoker=(true|on|1)' from pg_class c where c.oid = t.oid), false)

union all
-- 15. materialized view na API (splinter: materialized_view_in_api) — não tem RLS
select case when anon_sel then 'alta' else 'media' end, 'matview_exposta', nspname || '.' || relname,
       'Materialized view não tem RLS: quem tem SELECT vê tudo.', nspname, relname, null, null
from tbl where relkind = 'm' and (anon_sel or auth_sel)

union all
-- 16. foreign table na API (splinter: foreign_table_in_api) — não tem RLS
select 'alta', 'foreign_table_exposta', nspname || '.' || relname,
       'Foreign table na API não respeita RLS.', nspname, relname, null, null
from tbl where relkind = 'f' and (anon_sel or auth_sel)

union all
-- 17. auth.users exposto por view/matview (splinter: auth_users_exposed)
select 'critica', 'auth_users_exposto', t.nspname || '.' || t.relname,
       'Objeto exposto na API lê auth.users (e-mails, telefones, metadados de todos os usuários).',
       t.nspname, t.relname, null, null
from tbl t
where t.relkind in ('v','m') and (t.anon_sel or t.auth_sel)
  and exists (
    select 1 from pg_depend d join pg_rewrite r on r.oid = d.objid
    join pg_class ref on ref.oid = d.refobjid join pg_namespace rn on rn.oid = ref.relnamespace
    where r.ev_class = t.oid and rn.nspname = 'auth' and ref.relname = 'users')

union all
-- 18. coluna com cara de segredo/PII sensível legível pela API (splinter: sensitive_columns_exposed)
select case when t.anon_sel then 'critica' else 'alta' end, 'coluna_sensivel', t.nspname || '.' || t.relname || '.' || a.attname,
       format('Coluna sensível legível pela API (anon=%s, authenticated=%s, rls=%s). Confirme se a policy filtra ou tire a coluna da API.', t.anon_sel, t.auth_sel, t.rls),
       t.nspname, t.relname, null, a.attname
from tbl t join pg_attribute a on a.attrelid = t.oid and a.attnum > 0 and not a.attisdropped
where (t.anon_sel or t.auth_sel)
  and a.attname ~* '(password|passwd|senha|secret|segredo|api_?key|access_?token|refresh_?token|service_role|private_?key|chave_privada|cpf|cnpj|rg$|ssn|card_?number|numero_cartao|cvv|iban|pix_key|chave_pix)'
  and has_column_privilege(case when t.anon_sel then 'anon' else 'authenticated' end, t.oid, a.attname, 'select')
  and (not t.rls or t.anon_sel)

union all
-- 19. bucket público
select 'media', 'bucket_publico', 'storage.buckets.' || b.id,
       format('Bucket público: todo arquivo é baixável por URL sem login. Limite de tamanho=%s, tipos permitidos=%s.',
              coalesce(b.file_size_limit::text, 'nenhum'), coalesce(array_to_string(b.allowed_mime_types, ','), 'todos')),
       'storage', b.id, null, null
from storage.buckets b where b.public

union all
-- 20. policy de storage que não amarra dono/pasta
select case when roles && array['anon','public']::name[] then 'critica' else 'alta' end,
       'storage_policy_frouxa', 'storage.objects :: ' || policyname,
       format('cmd=%s roles=%s using=(%s) check=(%s): não amarra auth.uid() ao owner nem à pasta do usuário.', cmd, array_to_string(roles, ','), qual, wc),
       'storage', 'objects', null, null
from pol
where schemaname = 'storage' and tablename = 'objects' and cmd in ('INSERT','UPDATE','DELETE','ALL')
  and (qual || wc) !~* 'auth\.uid\(\)|owner|foldername|has_role|is_admin|auth\.jwt'

union all
-- 21. listagem de arquivos aberta para anon (SELECT em storage.objects sem filtro)
select 'media', 'storage_listagem_aberta', 'storage.objects :: ' || policyname,
       format('SELECT em storage.objects para %s com using=(%s): qualquer um lista nomes de arquivos do bucket.', array_to_string(roles, ','), qual),
       'storage', 'objects', null, null
from pol
where schemaname = 'storage' and tablename = 'objects' and cmd in ('SELECT','ALL')
  and roles && array['anon','public']::name[]
  and qual !~* 'auth\.uid\(\)|owner|foldername'

union all
-- 22. extensão em public (splinter: extension_in_public)
select 'baixa', 'extensao_em_public', e.extname, 'Extensão no schema public: suas funções ficam expostas na API. Mova para o schema extensions.',
       'public', null, null, null
from pg_extension e join pg_namespace n on n.oid = e.extnamespace
where n.nspname = 'public' and e.extname not in ('plpgsql')

union all
-- 23. SSRF: funções de rede (pg_net/http/dblink) alcançáveis por anon/authenticated
select case when n.nspname in (select nspname from exposed) then 'critica' else 'media' end, 'funcao_rede_exposta', n.nspname || '.' || p.proname,
       format('Função de rede executável por anon=%s authenticated=%s (schema %s %s): o banco vira proxy para qualquer URL (SSRF).',
              has_function_privilege('anon', p.oid, 'execute'), has_function_privilege('authenticated', p.oid, 'execute'), n.nspname,
              case when n.nspname in (select nspname from exposed) then 'exposto na API' else 'com USAGE para os papéis da API' end),
       n.nspname, null, p.proname, null
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where ((n.nspname = 'net' and p.proname in ('http_get','http_post','http_delete'))
    or (n.nspname in ('extensions','public') and p.proname in ('http','http_get','http_post','http_put','http_delete','dblink','dblink_exec')))
  and ((has_function_privilege('anon', p.oid, 'execute') and has_schema_privilege('anon', n.oid, 'usage'))
    or (has_function_privilege('authenticated', p.oid, 'execute') and has_schema_privilege('authenticated', n.oid, 'usage')))

union all
-- 24. privilégio padrão: toda tabela nova nasce com grant para anon
select 'info', 'default_privilege_anon', coalesce(n.nspname, '(todos)') || ' :: ' || pg_get_userbyid(d.defaclrole),
       'Privilégio padrão concede acesso a anon em objetos novos. Tabela criada sem RLS nasce aberta para a internet.',
       n.nspname, null, null, null
from pg_default_acl d left join pg_namespace n on n.oid = d.defaclnamespace
where d.defaclobjtype = 'r' and array_to_string(d.defaclacl, ',') ~ '(^|,)anon=' and (n.nspname is null or n.nspname in (select nspname from exposed))

union all
-- 26. tabela na publicação realtime legível por anon
select 'media', 'realtime_exposto', pt.schemaname || '.' || pt.tablename,
       'Tabela publicada no Realtime e legível por anon: mudanças chegam em tempo real a quem assinar o canal.',
       pt.schemaname, pt.tablename, null, null
from pg_publication_tables pt
where pt.pubname = 'supabase_realtime'
  and has_table_privilege('anon', (quote_ident(pt.schemaname) || '.' || quote_ident(pt.tablename))::regclass, 'select')
  and (not (select c.relrowsecurity from pg_class c where c.oid = (quote_ident(pt.schemaname) || '.' || quote_ident(pt.tablename))::regclass)
       or exists (select 1 from pg_policies pp where pp.schemaname = pt.schemaname and pp.tablename = pt.tablename
                  and pp.cmd in ('SELECT','ALL') and pp.roles && array['anon','public']::name[]
                  and lower(replace(coalesce(pp.qual,''), ' ', '')) in ('true','(true)')))
union all
-- 27. SQL dinâmico em função exposta (padrão exec_sql/run_query gerado por IA) — splinter 0031/0032
select case when p.prosecdef then 'critica' else 'alta' end, 'sql_dinamico_exposto',
       n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
       format('Função plpgsql com EXECUTE de texto e parâmetro text, executável por anon=%s authenticated=%s, security definer=%s. Quem chama /rpc/%s roda SQL arbitrário.',
              has_function_privilege('anon', p.oid, 'execute'), has_function_privilege('authenticated', p.oid, 'execute'), p.prosecdef, p.proname),
       n.nspname, null, p.proname, null
from pg_proc p join pg_namespace n on n.oid = p.pronamespace join pg_language l on l.oid = p.prolang
where l.lanname = 'plpgsql' and n.nspname in (select nspname from exposed)
  and p.prosrc ~* 'execute\s+[a-z_(]' and p.prosrc !~* 'execute\s+format\s*\([^)]*%I'
  and 'text'::regtype = any(p.proargtypes::regtype[])
  and (has_function_privilege('anon', p.oid, 'execute') or has_function_privilege('authenticated', p.oid, 'execute'))
  and not exists (select 1 from pg_depend d where d.objid = p.oid and d.deptype = 'e')

union all
-- 28. policy usa auth.role() (depreciado; quebra com login anônimo)
select 'baixa', 'policy_auth_role', schemaname || '.' || tablename || ' :: ' || policyname,
       'A policy usa auth.role(), depreciado. Com login anônimo ligado, o anônimo também é "authenticated". Use TO authenticated + auth.uid().',
       schemaname, tablename, null, null
from pol where (qual || wc) ~* 'auth\.role\(\)'

union all
-- 29. fila pgmq exposta sem RLS (splinter 0019)
select 'critica', 'fila_pgmq_exposta', n.nspname || '.' || c.relname,
       'Fila pgmq exposta pela API sem RLS: qualquer um lê/insere mensagens.', n.nspname, c.relname, null, null
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'pgmq' and c.relname like 'q\_%' and c.relkind = 'r' and not c.relrowsecurity
  and (has_table_privilege('anon', c.oid, 'select') or has_table_privilege('authenticated', c.oid, 'select'))
  and 'pgmq_public' = any(string_to_array(replace(coalesce(current_setting('pgrst.db_schemas', true), ''), ' ', ''), ','))
)
select coalesce(json_agg(a order by array_position(array['critica','alta','media','baixa','info'], a.severidade), a."check", a.objeto), '[]'::json)::jsonb as resultado
from achados a;
