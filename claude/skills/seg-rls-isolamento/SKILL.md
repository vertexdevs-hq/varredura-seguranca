---
name: seg-rls-isolamento
description: Auditoria e correção de RLS no Supabase/Postgres com foco no que vaza de verdade - policies, grants efetivos de anon/authenticated/service_role/PUBLIC, isolamento entre clientes (multi-tenant), escalada de privilégio (usuário se dando admin), funções SECURITY DEFINER, views sem security_invoker, storage. Traz as consultas de prova por papel e os padrões corretos de policy. Use ao revisar ou escrever policy, quando pedirem "RLS está certo?", "um cliente vê o do outro?", "o usuário consegue virar admin?", "revisa as policies".
---

# RLS, isolamento e escalada

## Modelo mental (Supabase)

- A API (PostgREST) entra no banco como `anon` (sem login) ou `authenticated` (com JWT). `service_role` ignora RLS.
- **Grant decide se a tabela é alcançável; RLS decide quais linhas.** Tabela em `public` com grant para `anon` e
  RLS desligado = a internet lê tudo com a anon key (que está no front, é pública).
- `revoke … from public` NÃO tira o grant explícito que o Supabase dá a `anon`/`authenticated`. Revogue nominalmente.
- Funções: `EXECUTE` vai para `PUBLIC` por padrão. Função em `public` = `/rest/v1/rpc/<nome>`.
- Sem `WITH CHECK`, o Postgres reaplica o `USING` na linha nova. O furo é `WITH CHECK (true)` ou check que não amarra o dono.
- `TO authenticated` sozinho não isola nada: todo cliente logado é `authenticated`.
- `user_metadata` / `raw_user_meta_data` é editável pelo próprio usuário (`auth.updateUser`). Autorização só por
  `app_metadata` ou tabela de papéis.
- View sem `security_invoker = true` roda como o dono e ignora o RLS de baixo. Materialized view não tem RLS.

## Provas por papel (somente leitura)

```sql
-- o que a internet (anon) lê
select set_config('role','anon',true), set_config('request.jwt.claims','{"role":"anon"}',true);
select count(*) from public.<tabela>;

-- o que o usuário A (cliente X) lê do cliente Y
select set_config('role','authenticated',true),
       set_config('request.jwt.claims','{"sub":"<uuid-A>","role":"authenticated"}',true),
       set_config('request.jwt.claim.sub','<uuid-A>',true);
select org_id, count(*) from public.<tabela> group by 1;   -- mais de 1 org = vazamento
```

Grants efetivos de uma tabela/coluna/função:

```sql
select r, has_table_privilege(r, 'public.<t>', 'select') sel, has_table_privilege(r, 'public.<t>', 'update') upd
from unnest(array['anon','authenticated','service_role']) r;
select has_column_privilege('authenticated', 'public.profiles', 'is_admin', 'update');
select has_function_privilege('anon', 'public.<f>(<args>)', 'execute');
```

## Padrões corretos

Dono da linha:

```sql
alter table public.notas enable row level security;
create policy "dono" on public.notas for all to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
```

Multi-tenant (pertencimento por função, sem recursão de RLS):

```sql
create or replace function public.minhas_orgs() returns setof uuid
language sql stable security definer set search_path = '' as $$
  select org_id from public.members where user_id = (select auth.uid())
$$;
revoke execute on function public.minhas_orgs() from public, anon;
grant execute on function public.minhas_orgs() to authenticated;

create policy "tenant lê" on public.leads for select to authenticated
  using (org_id in (select public.minhas_orgs()));
create policy "tenant grava" on public.leads for insert to authenticated
  with check (org_id in (select public.minhas_orgs()));
create policy "tenant altera" on public.leads for update to authenticated
  using (org_id in (select public.minhas_orgs())) with check (org_id in (select public.minhas_orgs()));
```

Anti-escalada:

```sql
-- 1) coluna de poder fora do alcance do usuário
revoke update on public.profiles from authenticated;
grant update (nome, avatar_url, telefone) on public.profiles to authenticated;
-- 2) papéis numa tabela própria, escrita só por admin da org ou backend
create policy "admin adiciona membro" on public.members for insert to authenticated
  with check (exists (select 1 from public.members m where m.org_id = members.org_id
                      and m.user_id = (select auth.uid()) and m.role in ('owner','admin')));
-- 3) defesa extra: trigger que impede mudar role/is_admin sem service_role
create or replace function public.trava_papel() returns trigger language plpgsql as $$
begin
  if new.is_admin is distinct from old.is_admin and current_setting('role', true) <> 'service_role' then
    raise exception 'alteração de papel não permitida';
  end if;
  return new;
end $$;
create trigger trava_papel before update on public.profiles for each row execute function public.trava_papel();
```

SECURITY DEFINER exposta: `set search_path = ''`, nomes qualificados, conferir `auth.uid()` no corpo,
`revoke execute … from public, anon` e conceder só a quem precisa. Antes de revogar, `grep -rn "rpc('<nome>'" src/`.

View: `alter view public.<v> set (security_invoker = true);`

Storage por pasta do usuário:

```sql
create policy "dono do arquivo" on storage.objects for all to authenticated
  using (bucket_id = 'docs' and (storage.foldername(name))[1] = (select auth.uid())::text)
  with check (bucket_id = 'docs' and (storage.foldername(name))[1] = (select auth.uid())::text);
```

Bucket com documento privado: `public = false` e `createSignedUrl` com expiração curta.

## Escrever a correção

Migration idempotente em `supabase/migrations/<timestamp>_seguranca_<slug>.sql`: `drop policy if exists` antes de
`create policy`, revogação nominal, comentário do que muda para o app. Teste com as provas acima antes e depois.
Nunca "corrija" desligando RLS ou abrindo policy.
