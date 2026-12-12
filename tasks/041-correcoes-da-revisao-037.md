---
id: "041"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["040"]
arquivos: [.gitignore, .dockerignore, docs/docker.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 037

Achados da revisão do commit `2766e80`. A entrega foi aprovada: nenhum nome de segredo da tarefa nem de specs/003
chega ao Git ou ao contexto do build (9.239 iscas, 0 escapes), e a exceção de arquivos de código não abre caminho
real para um segredo. Todos os itens são de severidade baixa. (O achado de arquivos legítimos ignorados em
silêncio dentro de pastas `secrets/` e `logs/` do código-fonte foi para a tarefa 039: a regra fica como está e o
`make check` passa a acusar.)

## O que fazer

1. Mais nomes que hoje ficam versionáveis e entram no build, em qualquer caixa e nos dois arquivos: logs
   rotacionados e compactados por terceiros (`service.log.1`, `service.log.gz`), `backup.tar`, `backup.tar.xz` e
   outras compressões de `*backup*`, `.env_local`, `env.local`, `x.token.old`, `x.dump.1`, `x.sql.gz.1`,
   `x.sql.zst`, `x.sql.xz`, `secrets.json`, `x.pkcs8`, `#master.key#` (cópia automática do Emacs), `cpu.prof.1`.
   Nenhum arquivo versionado pode passar a ser ignorado (`git ls-files -ci --exclude-standard` vazio).
2. O cabeçalho do `.gitignore` diz que `!/cmd/**/`, `!/internal/**/` e `!/web/src/**/` "só desfazem, para pastas, o
   que vem antes". Isso vale dentro do arquivo: as linhas também desfazem exclusões de PASTA vindas do ignore
   global do usuário e de `.git/info/exclude` (medido: `internal/x/.history/a.txt` e `internal/x/build/a.txt`
   passam a aparecer). Corrigir o texto; se houver forma de não desfazer as exclusões de fora sem perder o item 3
   da tarefa 037, usar.
3. Os textos falam em duas diferenças entre os dois arquivos; há uma terceira: arquivo de código dentro de PASTA
   com nome de segredo (`internal/dd.key/a.go`, `cmd/dd.db/a.go`, `internal/coverage.d/a.go`) é ignorado pelo Git
   e entra no build. Igualar (o build também exclui) ou declarar.
4. `docs/docker.md` passa a citar, junto da exceção de `testdata/`, os casos prováveis das próximas fases que
   precisam de exceção por caminho: arquivo de ambiente de exemplo (`deploy/examples/*.env`), backups de teste
   (`*backup*.tar.gz`, `*.zip`), saídas esperadas (`*.out`, `*.log`) em `testdata/`.

## Critérios de aceite

- [ ] Cada nome do item 1, em três caixas, é ignorado pelo Git e não chega ao contexto nem ao estágio `source`.
- [ ] `git ls-files -ci --exclude-standard` vazio, com e sem `core.ignorecase=false`.
- [ ] `make containers` e `docker build --target test .` passam no commit entregue, depois do rebase final.
