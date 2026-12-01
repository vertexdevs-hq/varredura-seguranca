---
description: Varredura de segurança do projeto (Supabase/Lovable/Vercel/React) com relatório datado, exploit reproduzível e correção sugerida. Use "/varredura-seguranca" (completa, com análise dos agentes), "/varredura-seguranca rapida" (só a CLI) ou "/varredura-seguranca diaria" (modo da rotina, sem perguntas).
argument-hint: "[completa|rapida|diaria|configurar|agendar HH:MM]"
allowed-tools: Bash, Read, Grep, Glob, Write, Agent
---

# /varredura-seguranca

Argumento recebido: `$ARGUMENTS` (vazio = `completa`).

Você conduz a varredura de segurança diária deste projeto. A CLI determinística faz a coleta e as provas;
você confirma, prioriza e escreve a análise. **Tudo é somente leitura.**

## Regras que não mudam

1. Nunca altere banco, storage, edge function, auth ou deploy. Só `SELECT` (via `varredura sql`), `GET`/`OPTIONS`
   e SQL dentro de `begin … rollback`. Escrita com rollback só em homologação e só se o usuário pedir.
2. Nunca imprima valor de segredo. Cite arquivo, linha, tipo e os 6 primeiros caracteres, no máximo.
3. Correção é **proposta**: escreva os arquivos em `relatorios-seguranca/correcoes/`, não aplique. Aplicar exige
   o ok explícito do usuário naquele momento. Projeto Lovable: a correção entra por commit no repositório
   sincronizado (git-first); não peça ao agente do Lovable para "resolver".
4. Num app Supabase o navegador fala direto com o banco: **a fronteira é o RLS, não o front**. Checagem de
   permissão que só existe no React não protege nada (o oposto da regra comum de "client-side não é vuln").

## 1. Achar a CLI

Use o primeiro caminho que existir, sempre chamando direto (sem `$(...)`, que o modo headless bloqueia):

1. `.claude/varredura-seguranca/bin/varredura` (instalação no projeto)
2. `~/.claude/varredura-seguranca/bin/varredura` (instalação do usuário)
3. `varredura` (no PATH)

```bash
ls .claude/varredura-seguranca/bin/varredura ~/.claude/varredura-seguranca/bin/varredura 2>/dev/null
.claude/varredura-seguranca/bin/varredura doctor      # ou o caminho que existir
```

Nos passos abaixo, `varredura` = esse caminho. **Se a CLI não existir ou falhar, pare e diga o erro.
Nunca escreva o relatório à mão no lugar dela** (o relatório datado e o `.json` são a fonte da comparação diária).

Se o `doctor` mostrar que falta `.varredura.env` (ou o argumento for `configurar`): copie
`~/.claude/varredura-seguranca/.varredura.env.example` para a raiz do projeto como `.varredura.env`,
garanta que `.varredura.env` está no `.gitignore` e preencha o que der para descobrir sozinho
(`SUPABASE_URL` e a anon key costumam estar em `src/integrations/supabase/client.ts` ou no `.env` com `VITE_`;
`APP_URL` no `vercel.json`, README ou no painel). Para o que só o usuário tem (`DATABASE_URL` de um papel
só-leitura, `SUPABASE_ACCESS_TOKEN`), peça uma vez, numa mensagem só. Modo `diaria`: não pergunte nada; rode
com o que houver e registre na análise o que ficou de fora.

Argumento `agendar HH:MM`: rode `varredura agendar HH:MM --com-claude` e mostre `crontab -l | grep varredura`.

## 2. Rodar a varredura

```bash
varredura run
```

Saída: `relatorios-seguranca/AAAA-MM-DD.md` (relatório do dia), `.json` (dados) e `ULTIMO.md`.
O relatório já traz, por achado: severidade, exploit reproduzível e correção sugerida.
Argumento `rapida`: pare aqui e resuma (contagem por severidade, os 5 piores, o que é novo desde ontem).

## 3. Confirmar e aprofundar (completa e diaria)

Leia o JSON. Trabalhe só com **crítica e alta** (na `diaria`, só as marcadas `"novo": true`, mais as
críticas que persistem). Em paralelo, numa única mensagem:

- **seg-cacador-exploits**: recebe a lista de achados de banco/edge/storage. Confirma cada um com consulta
  real (`varredura sql "..."` com `set local role` em transação desfeita), troca os placeholders do exploit
  por nomes reais (tabela, coluna, policy, rota) e procura a **cadeia** (ex.: anon lê `members` → descobre
  `org_id` → escala).
- **seg-revisor-front-web**: recebe os achados de front, web, segredos e dependências. Confirma no código e
  diz se o CVE afeta o caminho usado de fato.
- **seg-verificador-falso-positivo**: recebe TODOS os críticos/altos e devolve, por ID, `confirmado | falso
  positivo | precisa de dado`, com o motivo. Achado sem prova vira "não confirmado"; não some do relatório.

## 4. Escrever a análise

Arquivo `relatorios-seguranca/AAAA-MM-DD-analise.md`:

```
# Análise de segurança · <projeto> · <data>
Veredito: 🔴 crítico explorável hoje | 🟠 corrigir esta semana | 🟢 sem crítica/alta
Resumo em 3 linhas: o pior risco, quem consegue explorar (anon / qualquer logado / cliente vizinho) e o que vaza.

## Plano (ordem de correção)
1. [CRÍTICA] <título> · ID <id> · esforço P/M/G
   Exploit (confirmado em <data>): <comando real>
   Correção: relatorios-seguranca/correcoes/<data>/01_<slug>.sql
   Como verificar depois: <comando que deve falhar/voltar vazio>
...
## Cadeias de ataque
## Falsos positivos descartados (e por quê)
## O que não foi coberto hoje (e o que falta configurar)
```

Para cada crítica/alta confirmada, escreva `relatorios-seguranca/correcoes/<data>/NN_<slug>.sql` (ou `.ts`/`.json`):
idempotente (`drop policy if exists` antes de `create policy`; `revoke … from public, anon, authenticated`
explícito), com comentário de 1 linha do que corrige e do que pode quebrar. Antes de propor revogar uma
função ou tabela, `grep -rn "rpc('<nome>'\|from('<tabela>')" src/` para ver se a tela usa antes do login.

## 5. Responder

Em até 10 linhas: veredito, contagem, os 3 piores com o exploit de uma linha, o que é novo desde a última
varredura, e o caminho dos dois arquivos. No modo `diaria`, nada mais (é lido depois).
