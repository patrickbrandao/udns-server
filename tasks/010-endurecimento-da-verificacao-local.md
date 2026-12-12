---
id: "010"
status: em-andamento
responsavel: sub-agente revisor (sessão autônoma)
reservada-em: 2026-12-11
papel: revisor
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["013"]
arquivos: [Makefile, .golangci.yml, .githooks/, scripts/, test/, docs/development.md]
---

# Endurecimento da verificação local

Reúne os achados das revisões das tarefas 002 (commit `1ce7eac`), 006 e 008. Regra da sessão: a verificação nunca é
afrouxada para uma entrega passar.

## O que fazer

1. **Severidade alta.** `scripts/gitleaks.toml`: a allowlist vale para qualquer regra e arquivo e não é ancorada; um
   token real que contenha um dos trechos passa (`ghp_0123456789abcdef…`, chave OpenSSH, `password = "…fedcba9876543210"`).
   Estreitar: só a regra `generic-api-key`, só arquivos `_test.go`, padrões ancorados no valor inteiro, e só os que
   cobrem achados reais da árvore e do histórico (hoje três, do commit `8e4fa18`). Versão testada na revisão:
   `targetRules = ["generic-api-key"]`, `condition = "AND"`, `paths = ['''_test\.go$''']`,
   `^(fedcba9876543210)+(-previous)?$` e `^AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=?$`.
2. **Severidade alta.** A etapa `build` (`go build -o dir/ ./...`) só compila o que um `main` alcança: um erro de
   compilação só em linux/arm64 em `internal/config` passou. Compilar todos os pacotes (e os testes, com `go vet`) para
   linux/amd64 e linux/arm64.
3. **Severidade alta.** `.githooks/pre-push` só avisa quando o que verifica não é o que envia: com árvore suja (arquivo
   não rastreado do qual o commit depende) e com envio de commit que não é o HEAD (`git push origin outro:main`), o
   envio passou com teste quebrado e com segredo. Nos dois casos o gancho deve verificar exatamente o commit enviado
   (por exemplo, em cópia limpa temporária) ou barrar o envio.
4. **Severidade média.** `lint`, `test` e `coverage` rodam só para o sistema da máquina. O produto é só Linux (D-0027):
   um arquivo `//go:build linux` com erro de lint e sem teste passou, com 100% na tabela. Rodar o lint para Linux
   (amd64 e arm64) e rodar os testes com cobertura também em Linux (contêiner Docker; specs/002 já exige Docker na
   máquina), valendo a cobertura mínima medida em Linux.
5. **Severidade média.** `govulncheck` só falha quando o símbolo vulnerável é alcançado. Regra (D-0053): `make check`
   continua assim; `make check-full` falha também quando um **pacote importado** tem vulnerabilidade conhecida.
6. Remover do `.golangci.yml` as exceções criadas para o código da tarefa 003 passar: errorlint `errorf: false`,
   gosec G101 em `_test.go` e gosec G304 em `internal/config/`. A tarefa 013 deixa o código pronto para isso. A exceção
   de gosec G301/G302/G304/G306 em `_test.go` fica (D-0053).
7. Ligar o script npm `test:browser` de `web/` ao `make check-full` (exige Chrome; variável `CHROME_PATH`).
8. `make check` roda `npm run build` antes dos testes Go e **falha** se `TestFirstLoadBudget` for pulado quando `web/`
   existe: o limite de 500 KB (specs/011, RNF-01) não pode passar em silêncio.
9. `make check` não depende de scripts de instalação do npm (`npm ci --ignore-scripts`). Corrigir o comentário do
   `Makefile` que ainda cita o `postinstall`, removido na tarefa 009.
10. `make check` falha quando `go mod tidy -diff` mostra diferença.
11. Corrigir `docs/development.md`: o que o gancho barra, os valores falsos recomendados para testes e o alcance da
    compilação.
12. Acrescentar ao `make check-selftest` um caso para cada item acima.

## Critérios de aceite

- [ ] Os sete tokens de teste da revisão são apontados pelo gitleaks; árvore e histórico atuais passam.
- [ ] Erro de compilação só em linux/arm64, em pacote fora do alcance de `main`, falha o `make check`.
- [ ] O gancho barra o envio de commit quebrado que não é o HEAD e o envio com árvore suja de que o commit depende.
- [ ] Arquivo `//go:build linux` com erro de lint, ou sem cobertura mínima, falha o `make check`.
- [ ] `make check-full` falha quando o teste em navegador falha.
- [ ] Definition of Done (specs/002) atendida.
