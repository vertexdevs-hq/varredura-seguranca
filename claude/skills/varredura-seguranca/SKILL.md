---
name: varredura-seguranca
description: Varredura de segurança diária de apps feitos com Lovable, Supabase, Vercel, React e Claude Code. Cobre RLS e policies, grants efetivos (anon, authenticated, service_role, PUBLIC), SECURITY DEFINER e views que furam RLS, isolamento entre clientes (multi-tenant), escalada de privilégio, JWT nas edge functions, HMAC de webhooks, buckets do storage, segredos no repo e no bundle, headers e CSP da Vercel, CVEs das dependências e OWASP Top 10 no front. Gera relatório datado com severidade, exploit reproduzível e correção. Use quando pedirem "varredura de segurança", "audita a segurança", "meu app está seguro?", "relatório de segurança do dia", "tem vazamento entre clientes?", ou pelo comando /varredura-seguranca.
---

# Varredura de segurança

Duas camadas:

1. **CLI `varredura`** (determinística, sem IA): coleta, prova e escreve `relatorios-seguranca/AAAA-MM-DD.md` + `.json`.
   É o que a rotina diária roda sozinha.
2. **Agentes** (`seg-orquestrador`, `seg-cacador-exploits`, `seg-revisor-front-web`, `seg-verificador-falso-positivo`):
   confirmam, encadeiam e escrevem a análise com o plano de correção.

## Comandos

```bash
varredura doctor                 # o que está configurado e o que vai rodar
varredura run                    # varredura completa, relatório do dia
varredura run --so banco,edge    # só alguns módulos: banco, edge, segredos, web, deps, front, claude
varredura run --falhar-em alta   # exit 2 se houver alta/crítica (use em CI)
varredura sql "select ..."       # SQL só-leitura no banco do projeto
varredura agendar 07:00 [--com-claude]   # rotina diária no cron
```

Sem `varredura` no PATH: `~/.claude/varredura-seguranca/bin/varredura`.

## Configuração (`.varredura.env` na raiz do projeto, fora do git)

| Variável | Para quê | Obrigatória |
|---|---|---|
| `DATABASE_URL` | banco (de preferência um papel só-leitura, ver abaixo) | uma das duas |
| `SUPABASE_ACCESS_TOKEN` + `SUPABASE_PROJECT_REF` | banco pela Management API + edge publicadas + config de Auth | uma das duas |
| `SUPABASE_URL` + `SUPABASE_ANON_KEY` | prova externa pela REST (o que a internet vê) | recomendada |
| `APP_URL` | headers, CSP e segredos no bundle publicado | recomendada |
| `VARREDURA_USUARIO_TESTE_A/B` | UUIDs de 2 usuários de clientes diferentes (prova de isolamento) | recomendada |
| `VARREDURA_TABELAS_PUBLICAS` | tabelas que são públicas de propósito (não alarmar) | não |
| `VARREDURA_IGNORAR` | IDs ou checks aceitos como risco | não |

Papel só-leitura recomendado para a rotina (rodar uma vez como `postgres`):

```sql
create role varredura login password '<gerar>' in role pg_read_all_data;
grant anon, authenticated to varredura;   -- para simular os papéis da API (set role)
alter role varredura set default_transaction_read_only = on;
```

## Garantias

- Nada é escrito no banco, no storage, nas funções nem na config de Auth. Provas por papel rodam em transação
  só-leitura (`set_config('role', 'anon', true)` + claims). Prova de escrita só com `VARREDURA_PROVA_ESCRITA=1`,
  via psql, com `rollback`, e só em homologação.
- Segredos aparecem mascarados (`sk-proj-…(56 chars)`).
- Relatório compara com o anterior: mostra o que é **novo** e o que foi **resolvido**.

## Como ler o relatório

Severidade: **crítica** (anon/qualquer um explora agora, ou chave mestra vazada), **alta** (logado lê/altera
dado de outro cliente, webhook forjável), **média** (precisa de condição extra), **baixa** (endurecimento),
**info**. Cada achado traz `Exploit reproduzível` (só GET ou SQL com rollback) e `Correção sugerida`.

Skills de apoio para corrigir: `seg-rls-isolamento`, `seg-edge-webhooks`, `seg-segredos`, `seg-web-owasp-react`,
`supabase-postgres-best-practices`.
