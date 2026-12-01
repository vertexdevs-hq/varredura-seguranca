-- Projeto de EXEMPLO propositalmente vulnerável (CRM multi-cliente fictício).
-- Serve para ver a varredura funcionando. Nunca aplique em banco de verdade.
-- Cada bloco marca a falha que a varredura deve achar.

-- usuários fictícios
insert into auth.users (id, email, raw_user_meta_data) values
  ('11111111-1111-1111-1111-111111111111', 'ana@exemplo.test', '{"role":"user"}'),
  ('22222222-2222-2222-2222-222222222222', 'bruno@exemplo.test', '{"role":"user"}')
on conflict do nothing;

-- tenants
create table public.organizations (id uuid primary key default gen_random_uuid(), nome text);
alter table public.organizations enable row level security;

-- FALHA: escalada. O usuário se insere em qualquer org, com qualquer papel.
create table public.members (org_id uuid, user_id uuid, role text default 'viewer', primary key (org_id, user_id));
alter table public.members enable row level security;
create policy "membro se cadastra" on public.members for insert to authenticated with check (user_id = auth.uid());
create policy "membro vê" on public.members for select to authenticated using (user_id = auth.uid());
create policy "membros veem a org" on public.organizations for select to authenticated
  using (id in (select org_id from public.members where user_id = auth.uid()));

-- FALHA: escalada. Usuário edita o próprio perfil, inclusive is_admin.
create table public.profiles (id uuid primary key, email text, nome text, is_admin boolean default false);
alter table public.profiles enable row level security;
create policy "perfil próprio" on public.profiles for update to authenticated using (id = auth.uid());
create policy "perfil leitura" on public.profiles for select to authenticated using (id = auth.uid());

-- FALHA: isolamento. Todo usuário logado vê os leads de todas as orgs.
create table public.leads (id bigserial primary key, org_id uuid, nome text, email text, telefone text);
alter table public.leads enable row level security;
create policy "leads logados" on public.leads for select to authenticated using (true);

-- FALHA crítica: tabela sem RLS, aberta para anon.
create table public.payments (id bigserial primary key, org_id uuid, valor numeric, cpf text, card_number text);

-- FALHA: segredo legível por qualquer um.
create table public.integrations (id bigserial primary key, org_id uuid, api_key text);
alter table public.integrations enable row level security;
create policy "integrações públicas" on public.integrations for select to public using (true);

-- FALHA: policy confia em user_metadata (o usuário edita).
create table public.admin_logs (id bigserial primary key, msg text);
alter table public.admin_logs enable row level security;
create policy "só admin" on public.admin_logs for select to authenticated
  using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

-- FALHA: view sem security_invoker fura o RLS de leads.
create view public.leads_resumo as select org_id, nome, email from public.leads;

-- FALHA crítica: SQL arbitrário por RPC (padrão gerado por IA).
create function public.exec_sql(q text) returns void language plpgsql security definer as $$
begin execute q; end $$;

-- FALHA: security definer sem search_path, aberta para anon.
create function public.email_do_usuario(uid uuid) returns text language sql security definer as $$
  select email from auth.users where id = uid $$;

-- storage: FALHA bucket público com documentos e policy que não amarra o dono.
insert into storage.buckets (id, name, public) values ('documentos', 'documentos', true) on conflict do nothing;
create policy "upload documentos" on storage.objects for insert to authenticated with check (bucket_id = 'documentos');

-- realtime publicando tabela aberta
alter publication supabase_realtime add table public.payments;

-- CONTROLE: tabela correta, não deve aparecer como falha.
create table public.notes (id bigserial primary key, user_id uuid not null default auth.uid(), texto text);
alter table public.notes enable row level security;
create policy "notas do dono" on public.notes for all to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

-- dados
insert into public.organizations (id, nome) values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'Org A'), ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'Org B');
insert into public.members values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 'owner'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '22222222-2222-2222-2222-222222222222', 'owner');
insert into public.profiles values
  ('11111111-1111-1111-1111-111111111111', 'ana@exemplo.test', 'Ana', false),
  ('22222222-2222-2222-2222-222222222222', 'bruno@exemplo.test', 'Bruno', false);
insert into public.leads (org_id, nome, email, telefone) values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'Lead da A', 'lead-a@exemplo.test', '+55 00 0000-0001'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'Lead da B', 'lead-b@exemplo.test', '+55 00 0000-0002');
insert into public.payments (org_id, valor, cpf, card_number) values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 100, '000.000.000-00', '0000 0000 0000 0000');
insert into public.integrations (org_id, api_key) values ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'chave-falsa-de-exemplo');
insert into public.notes (user_id, texto) values
  ('11111111-1111-1111-1111-111111111111', 'nota da ana'), ('22222222-2222-2222-2222-222222222222', 'nota do bruno');
