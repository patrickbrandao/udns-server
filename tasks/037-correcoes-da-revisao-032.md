---
id: "037"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["036"]
arquivos: [.gitignore, .dockerignore, docs/docker.md, deploy/dev/README.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 032

Achados baixos da revisão do commit `9ec150b`. Os cinco itens da 032 estão atendidos: nenhum nome listado nos dois
arquivos escapa, em qualquer caixa, e a IPC System V está fechada.

## O que fazer

1. Nomes plausíveis deste projeto ainda fora dos dois arquivos (não ignorados pelo Git com
   `core.ignorecase=false` e presentes em `/src` do estágio `source`):
   - cópias do banco: `udns.db.old`, `udns.db.1`, `udns.db-20261212`, `x.sqlite.old`, `x.db.gz`, `x.sql.gz`
     (arquivos `*.sql` de migração continuam versionáveis);
   - cópias de certificado e de cofre: `x.crt.old`, `x.cer.1`, `x.der.old`, `x.pkcs12.old`, `x.jks.old`,
     `x.kdbx.old`;
   - cópia de editor terminada em `~` de qualquer nome de segredo: `master.key~`, `key.pem~`, `id_rsa~`, `.env~`;
   - chave privada DNSSEC no formato do BIND: `K*.private` (o par `K*.key` já é ignorado);
   - variantes de `.env`: `.envrc`, `.env-local`, `prod.env`, `udns.env`;
   - backups compactados fora de `/backups/`: `backup*.tar.gz`, `backup*.tgz`, `backup*.zip`.
2. Os dois arquivos afirmam cobrir "os mesmos nomes", mas `.env.example` em `cmd/`, `internal/` ou `web/` é
   versionável e fica fora do build, e um arquivo chamado `secrets` fica fora do build e não é ignorado pelo Git.
   Igualar, ou corrigir o texto.
3. Pastas legítimas `secrets/` e `logs/` somem do Git e do build: `internal/x/secrets/secrets.go`,
   `web/src/pages/secrets/index.tsx` e `web/src/pages/logs/index.tsx` são ignorados, e no Git a exceção por arquivo
   não funciona dentro de pasta ignorada. A tela de logs da F4 torna `web/src/pages/logs/` provável. Os padrões de
   PASTA (`secrets/`, `logs/`) deixam de valer dentro de `cmd/`, `internal/` e `web/src/`; os padrões por NOME de
   arquivo continuam valendo em toda parte. Também hoje ignorados por engano: `id_rsa.go`, `foo.key.go` (código
   com extensão `.go`, `.ts`, `.tsx`, `.md` não é cópia de chave).
4. O cabeçalho dos dois arquivos e `docs/docker.md` explicam como versionar um arquivo de TESTE com nome de
   segredo em `testdata/` (chave ou certificado de teste): exceção com caminho completo, no fim do arquivo, nos dois
   arquivos. A revisão confirmou que funciona com `server.crt`.
5. `deploy/dev/README.md` e `docs/docker.md` ainda mandam subir o grupo com `docker compose up --build -d`. Passam
   a citar `make dev-up` e `make dev-down [DATA=1]` (tarefa 022) como caminho principal, mantendo o comando do
   Compose para quem não usa `make`.

## Critérios de aceite

- [ ] Iscas de cada nome do item 1, em três caixas, ignoradas pelo Git e fora do estágio `source`.
- [ ] Os arquivos do item 3 versionáveis e presentes no build; `git ls-files -ci --exclude-standard` vazio.
- [ ] Definition of Done (specs/002) atendida.
