# Varredura de segurança para Claude Code

Agente que roda todo dia dentro do seu projeto e procura brechas de segurança em apps feitos com
**Lovable, Supabase, Vercel, React e Claude Code**. Cada achado sai com **severidade**, **exploit reproduzível**
e **correção sugerida**, num relatório datado. Nada é alterado: a varredura só lê.

## O que ela verifica

| Área | O que procura |
|---|---|
| Banco | RLS desligado, policies `true`, grants efetivos de `anon`/`authenticated`/`service_role`/`PUBLIC`, `WITH CHECK (true)`, policy que confia em `user_metadata` |
| Isolamento | um cliente lendo dado de outro (provado logando como 2 usuários de teste) |
| Escalada | usuário que consegue se dar admin, trocar de plano ou entrar em outra empresa |
| Funções e views | `SECURITY DEFINER` exposta, SQL dinâmico por RPC, view sem `security_invoker`, `auth.users` exposto |
| Storage | bucket público, policy que não amarra o dono, listagem aberta |
| Edge functions | `verify_jwt` desligado, claims lidas sem validar assinatura, `user_id` vindo do corpo, CORS, SSRF |
| Webhooks | ausência de verificação HMAC / assinatura |
| Segredos | chave no código, no `.env` versionado, no histórico do git e no JavaScript publicado |
| Vercel | headers de segurança e qualidade da CSP |
| Dependências | CVEs (npm audit / base OSV), inclusive imports das edge functions |
| Front React | OWASP Top 10: XSS, injeção em filtro do Supabase, redirect aberto, postMessage, gate só visual |
| Claude Code | credencial escrita no `.mcp.json`, permissões largas versionadas |

## Instalar

Precisa de **Node.js 18+**. Recomendado: `psql` e `gitleaks`.

```bash
git clone https://github.com/vertexdevs-hq/varredura-seguranca.git
cd varredura-seguranca
./install.sh                                  # para todos os seus projetos (~/.claude)
./install.sh --projeto /caminho/do/projeto    # ou só para um projeto
```

Atualizar depois: `git pull && ./install.sh` na mesma pasta. Sem git, baixe o `.zip` da página de
releases e rode o mesmo `./install.sh` de dentro da pasta descompactada.

## Configurar (uma vez por projeto)

Na raiz do projeto, crie `.varredura.env` a partir de `.varredura.env.example` (ele fica fora do git).
O mínimo é **um** acesso ao banco:

- `DATABASE_URL` (de preferência um papel só-leitura, veja abaixo), **ou**
- `SUPABASE_ACCESS_TOKEN` + `SUPABASE_PROJECT_REF` (também libera edge functions publicadas e config de Auth).

Recomendado: `SUPABASE_URL` + `SUPABASE_ANON_KEY` (o que a internet vê), `APP_URL` (site publicado) e
`VARREDURA_USUARIO_TESTE_A/B` (2 usuários de teste de clientes diferentes, para provar o isolamento).

Papel só-leitura para a rotina (rode uma vez no SQL Editor do Supabase):

```sql
create role varredura login password 'troque-esta-senha' in role pg_read_all_data;
grant anon, authenticated to varredura;
alter role varredura set default_transaction_read_only = on;
```

Confira com `varredura doctor`.

## Usar

```bash
# no Claude Code, dentro do projeto
/varredura-seguranca            # varredura + análise dos agentes + correções propostas
/varredura-seguranca rapida     # só a varredura

# no terminal
varredura run                   # gera relatorios-seguranca/AAAA-MM-DD.md
varredura agendar 07:00 --com-claude   # rotina diária
```

Saída em `relatorios-seguranca/`: o relatório do dia (`.md` e `.json`), a análise do Claude
(`AAAA-MM-DD-analise.md`) e as correções propostas em `correcoes/AAAA-MM-DD/`. Cada dia é comparado com o
anterior: você vê o que é novo e o que foi resolvido. Outras formas de agendar (rotina do Claude Code na nuvem,
GitHub Actions): `rotina/README.md`.

## Testar antes no exemplo

`exemplo/app-vulneravel.sql` é um banco de exemplo com 12 falhas plantadas. Aplique num projeto Supabase
**de teste** (nunca no de produção), aponte o `.varredura.env` para ele e rode `varredura run`.

## Segurança da própria ferramenta

- Só leitura: provas por papel rodam em transação só-leitura; na API, só `GET`/`OPTIONS`.
- Segredos aparecem mascarados no relatório. Os relatórios ficam fora do git.
- Correções são propostas em arquivo. Ninguém aplica nada sem você mandar.

Desinstalar: `./uninstall.sh` (ou `./uninstall.sh --projeto DIR`).
