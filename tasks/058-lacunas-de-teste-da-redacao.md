---
id: "058"
status: em-andamento
responsavel: agente dados (opus)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [internal/log/]
---

# Testes que faltam na redação de chaves

## O que fazer

Achados da revisão da 056 (commit `f1d88e2`). O código está certo; faltam testes que reprovem uma regressão.

1. **Baixa.** Nenhum teste fixa que a leitura única só vale sem maiúscula **de qualquer alfabeto**
   (`internal/log/redact.go:254-257`). Trocar `s.upper = true` por `s.upper = s.upper || size == 1` passa o pacote
   inteiro e deixa em claro `ÉÉpw`, `ΣΣsid`, `xÉÉpin`, `éÉÉpw`, `ÉÉsid` e `ÉÉotp`.
2. **Baixa.** Nenhum teste prova que a tabela de vereditos compara a chave inteira (`internal/log/encode.go:136-164`).
   Guardar e comparar só os 64 primeiros bytes passa o pacote inteiro e troca vereditos.
3. `TestLargeRecordStack` tem margem curta: até 4.915 B sem o defeito, limiar de 6.144 B, a partir de 7.045 B com ele.
   Aumente a separação (medida ou registro), sem afrouxar o que ele prova.

## Critérios de aceite

- [ ] As duas mutações dos itens 1 e 2 reprovam, com `-race` e sem.
- [ ] O item 2 cobre chaves de 65 a 128 B de mesmo início e vereditos opostos, conferindo contra `isSecretKey`.
- [ ] Os dois lados do `TestLargeRecordStack` medidos em macOS e Linux; a mutação `//go:noinline` segue reprovando.
- [ ] Nenhum arquivo de produção muda.
- [ ] Definition of Done (specs/002) atendida
