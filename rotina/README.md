# Rotina diária

Três jeitos, do mais simples ao mais completo. Todos geram `relatorios-seguranca/AAAA-MM-DD.md` no projeto.

## 1. cron (máquina ou servidor que fica ligado)

```bash
cd /caminho/do/projeto
varredura agendar 07:00               # só a CLI: relatório com exploit e correção
varredura agendar 07:00 --com-claude  # CLI + Claude Code headless: confirma, encadeia e escreve a análise
crontab -l | grep varredura-seguranca # conferir
varredura desagendar                  # remover
```

O `--com-claude` roda `claude -p "/varredura-seguranca diaria"` depois da CLI. Precisa do Claude Code logado
nessa máquina. O log fica em `relatorios-seguranca/rotina.log`.

## 2. Rotina do Claude Code (nuvem)

No Claude Code, dentro do repositório: `/schedule` e peça
"todo dia às 7h, rode /varredura-seguranca diaria neste repositório e me mostre o veredito".
A rotina na nuvem não enxerga a sua máquina: configure `SUPABASE_ACCESS_TOKEN`, `SUPABASE_PROJECT_REF`,
`SUPABASE_URL`, `SUPABASE_ANON_KEY` e `APP_URL` como variáveis/segredos do ambiente da rotina
(não use `DATABASE_URL` com senha de superusuário em ambiente compartilhado).

## 3. CI (GitHub Actions), opcional

`rotina/github-actions.yml` roda a CLI todo dia e a cada push, guarda o relatório como artefato e falha o job
se aparecer achado crítico. Copie para `.github/workflows/varredura-seguranca.yml` e cadastre os segredos.
