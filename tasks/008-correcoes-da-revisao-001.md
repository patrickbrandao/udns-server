---
id: "008"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-11
papel: api
fase: F0
spec: specs/001-arquitetura.md
depende-de: ["003"]
arquivos: [cmd/, docs/cli.md, README.md]
---

# Correções da revisão da tarefa 001

Achados da revisão do commit `fcfdac0`.

## O que fazer

1. **Severidade média.** `cmd/udns-server/deps_test.go`: `isStdlib` trata como biblioteca padrão todo import cujo
   primeiro elemento não tem ponto. Um módulo externo com caminho sem ponto, trazido por `replace` (por exemplo
   `module dnslib` em `third_party/dnslib`), passa na regra "só biblioteca padrão" de `internal/dns` e na lista de
   autorizadas (D-0024). Decidir o que é biblioteca padrão por fonte confiável (por exemplo, a lista de pacotes do
   próprio Go ou o `go.mod` lido, recusando `replace` e módulos fora da lista) e cobrir o caso com teste.
2. **Severidade baixa.** O campo `date` de `version` é a data do commit (specs/016, D-0053), mas `docs/cli.md` e o
   comentário em `version.go` o descrevem e injetam como data de compilação (`date -u`). Corrigir o texto e a receita
   de release para injetar a data do commit (`git log -1 --format=%cI` ou equivalente em UTC).
3. **Severidade baixa.** `README.md` ainda diz que não há código para instalar. Atualizar o estado do projeto, sem
   prometer o que ainda não existe.
4. `docs/cli.md` tem linha acima de 120 colunas, contra o `.editorconfig`. Ajustar se a verificação local cobrar.

Fora do alcance de um teste por imports, e por isso sem item aqui: outro pacote usar um `*sql.DB` exportado por
`internal/store`. O revisor confere isso em cada entrega de `store` (specs/001, "Dados").

## Critérios de aceite

- [ ] O caso do módulo externo sem ponto falha no teste de dependências, com teste que o reproduz.
- [ ] `version`, a documentação e a receita de release tratam `date` como data do commit.
- [ ] Definition of Done (specs/002) atendida.
