---
id: "044"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [.gitignore, .dockerignore, docs/docker.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 041

Achados da revisão do commit `49529d9`, todos de severidade baixa. A entrega foi aprovada: nenhum nome de segredo
de specs/003 nem das tarefas 032, 037 e 041 chega ao Git ou ao build (16.284 iscas, 0 escapes; divergência "Git
ignora, build inclui" igual a 0), e nenhum arquivo ou pasta legítimo provável passa a ser ignorado. Material do
revisor (fora do repositório): `/private/tmp/claude-502/s/629229712361/scratchpad/rev041-work/` (`rgen.py`, `reval.py`, `rrun.sh`, `r1/eval.txt`).

## O que fazer

1. Nomes que ainda escapam, em qualquer caixa e nos dois arquivos:
   - rotação com data do logrotate: `service.log-20261212`, `service.log-20261212.gz` (`*.log-*`; o bloco de
     bancos já tem `*.db-*`);
   - `x.heapsnapshot.1` (`*.heapsnapshot.*`); `x.sql.zip`, `x.sql.7z`, `x.sql.lz4` e as cópias `.*`;
     `udns.db_old` (`*.db_*`, e o mesmo para `sqlite`, `sqlite3` e `mmdb`);
   - backup cifrado: `backup.enc`, `backup.age`, `backup.gpg`, `backup.json.enc` (`*backup*.enc`, `.age`, `.gpg`,
     `.asc`, e `*.enc`/`*.age`/`*.gpg` de modo geral se nenhum arquivo versionado nem nome legítimo provável
     casar).
   Ficam de fora por decisão, citados em `docs/docker.md`: `dump.sql` e `backup.sql` (`*.sql` é versionável pelas
   migrações), um backup sem extensão, e nomes genéricos de outras ferramentas (`acme.json`, `terraform.tfstate`,
   `core`, `*.pcap`).
2. Diferença não declarada entre os dois arquivos: `.vscode/*` e `.claude/...` só valem na raiz no Git e em
   qualquer pasta no build (`web/.vscode/settings.json` é versionável e fica fora do build). Igualar (o Git
   também ignora em qualquer pasta, mantendo versionado o que hoje está versionado em `.claude/` e `.vscode/` da
   raiz) ou declarar nos dois cabeçalhos e em `docs/docker.md` ("Two differences remain").
3. `docs/docker.md`: o exemplo "An exception does not work inside a folder that Git ignores, such as
   `testdata/logs/`" está errado dentro do código-fonte (as pastas `logs` de `internal/` são reabertas, e a
   exceção por caminho funciona lá). Trocar por um exemplo verdadeiro (pasta `logs/` fora do fonte, ou pasta com
   nome de segredo, como `x.key/`).
4. `.gitignore:13` e `.dockerignore:132` passam de 120 colunas; `.gitignore:136` tem um trecho em inglês num
   comentário em português.

## Critérios de aceite

- [ ] Cada nome do item 1, em três caixas, é ignorado pelo Git e não chega ao contexto nem ao estágio `source`.
- [ ] `git ls-files -ci --exclude-standard` vazio, com e sem `core.ignorecase=false`; o estágio `source` contém
      exatamente os arquivos versionados de hoje.
- [ ] `make containers`, `docker build --no-cache --target test .` e `make check` passam no commit entregue,
      depois do rebase final.
