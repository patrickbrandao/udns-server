---
id: "039"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-12
papel: revisor
fase: F0
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["031"]
arquivos: [Makefile, scripts/, test/, docs/development.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 022

Achados da revisão do commit `c517ef8`. A entrega foi aprovada: nenhum teste ou script escreve, apaga ou varre fora
do repositório ou de pasta temporária; `make dist` serve para publicar a 0.0.1; o critério de saída da F0 no Docker
fica provado pelo `make containers`.

## O que fazer

1. **Média.** O comando de saúde não é conferido: com o `HEALTHCHECK` do `Dockerfile` (ou um `healthcheck:` no
   Compose) trocado para `udns-server version`, `make containers` passa. specs/003 pede Saúde =
   `udns-server healthcheck`. Conferir o comando na imagem (`Config.Healthcheck.Test`) e no contêiner em execução.
2. **Média.** Os limites esperados são circulares: com o `.env` alterado para 4 CPUs, 2 GB, 4096 processos e nofile
   65536/1048576, `make containers` passa, porque tudo é conferido contra o `.env` e nada confere o `.env` contra a
   spec. Os valores de specs/003 (1 CPU; 256 MB sem swap; 256 processos; 4096 e 8192 arquivos; log `local`, 3
   arquivos de 10 MB) ficam fixos no teste, e o `.env` versionado tem de ser igual a eles. A sonda passa a ler
   também `/proc/self/limits` (nofile e processos de dentro do contêiner).
3. **Baixa.** O estágio `test` do `Dockerfile` não é conferido: com `FROM test AS build` trocado por
   `FROM source AS build`, `make containers` passa. Conferir que a imagem final depende do estágio de testes.
4. **Baixa.** `make dist` e `make image` não exigem que o commit esteja no `origin/main`: recusar quando o `HEAD`
   não é ancestral de `origin/main`, salvo com uma variável explícita para ensaio local, que aparece na saída.
   Avisar (sem recusar) quando o `HEAD` não tem a tag `v<VERSION>`.
5. **Baixa.** `scripts/release.sh:97-101`: o comentário diz que a interface é embutida no binário, mas `cmd/` não
   importa o pacote `web` e o `dist` roda `npm ci` e `npm run build` sem efeito. Corrigir o comentário e só
   construir a interface quando o binário a importar (conferir por `go list -deps`).
6. Sobra a pasta vazia `.cache/containers/` depois de cada execução; a conferência de sobras cobre a pasta.
7. `test/check/selftest-containers.sh`: o `git ls-files | xargs | while` não detecta falha do primeiro comando.
   Casos novos no autoteste para os itens 1, 2 e 3.
8. Nenhum script ou teste consulta registro de imagens com um nome que contenha o nome do projeto (na revisão,
   `docker buildx imagetools inspect` com `<prefixo>/udns-server` consultou o Docker Hub). `docs/development.md`
   diz que `make image` não publica e como inspecionar a imagem só localmente.
9. (Revisão da tarefa 037, média/baixa.) Dentro de `cmd/`, `internal/` e `web/src/`, uma pasta `secrets/` ou
   `logs/` só deixa passar arquivos de código; o resto (`fixtures.json`, `__snapshots__/*.snap`,
   `testdata/vector.json`, `.svg`, `.yaml`) é ignorado em silêncio: `git add -A` pula sem aviso, e o gancho, que
   verifica uma cópia limpa do commit, só acusa se o teste importar o arquivo. A regra do `.gitignore` fica como
   está (lado seguro). O `make check` ganha uma etapa que reprova quando existe, em `cmd/`, `internal/`, `web/src/`
   ou `test/`, um arquivo ignorado pelo Git que não seja saída gerada conhecida (`node_modules`, `dist`, caches,
   cobertura), dizendo o caminho, o padrão que o ignora (`git check-ignore -v`) e como abrir a exceção por caminho
   (seção de `docs/docker.md`). Um caso no autoteste: `web/src/pages/logs/fixtures.json` plantado reprova; com a
   exceção por caminho, passa. A etapa não lê o conteúdo dos arquivos nem os imprime.
10. A tarefa 031 entregou a etapa `image-test` (o `make check` constrói o estágio `test` da imagem). Carregar o
   contexto do build leva cerca de 20 s; medir a causa (uma hipótese: as exceções `!web/**/...` fazem o BuildKit
   varrer `web/node_modules` inteiro) e relatar com números. A correção no `.dockerignore` é do papel `api` e vira
   tarefa própria; aqui, só a medição.
11. (Revisão da tarefa 040, baixa.) Nenhuma conferência garante que de `docs/` só entra `logging.md` no contexto do
   build, nem que de `deploy/` só entram os dois `config.yaml`: `baitDirs` (`test/containers/checks_test.go:377`)
   não planta iscas em `docs/` nem em `deploy/`, e trocar `!docs/logging.md` por `!docs` passaria no
   `make containers`. As iscas passam a cobrir `docs/`, `docs/sub/`, `deploy/`, `deploy/dev/` e `deploy/examples/`
   (segredos e também um arquivo comum, como `docs/x.md`), e o conjunto de arquivos admitidos de fora de `cmd/`,
   `internal/` e `web/` é conferido contra uma lista fixa.
12. (Revisão da tarefa 040, baixa; existe desde a tarefa 015.) `TestFileDiskFull`
   (`internal/log/accounting_test.go:687`) é pulado em toda execução automática: nada define
   `UDNS_TEST_FULL_DIR`. A execução dos testes em Linux do `make check` passa a oferecer uma pasta pequena e cheia
   de verdade (um `tmpfs` de poucos MiB no contêiner) e a definir a variável, e o `make check` reprova se algum
   teste Go for pulado sem estar numa lista de pulos conhecidos e justificados (por exemplo os que exigem root).
   Se o teste precisar de ajuste para rodar assim, relate para virar tarefa do papel `dados`.
13. Comandos `docker run` de scripts e testes usam `--pull=never` com imagens locais, para que um nome de imagem
   inexistente não seja consultado no registro (ocorrência na revisão da 040).
14. `docs/development.md` ainda diz que `internal/metrics/process_other.go` é a única exceção da etapa `orphans`;
   a tarefa 043 removeu o arquivo e a exceção (enviado por mensagem ao agente em 2026-12-12).

Aceito como está: `make dev-up` gera o `.env.local` de teste quando ele não existe (0600, sem imprimir valores).

## Critérios de aceite

- [ ] Os três defeitos plantados da revisão (itens 1, 2 e 3) passam a reprovar o `make containers`.
- [ ] `make check`, `make containers` e os casos afetados do autoteste passam.
- [ ] Definition of Done (specs/002) atendida.
