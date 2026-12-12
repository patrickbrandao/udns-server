---
id: "062"
status: aberta
responsavel:
reservada-em:
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: ["061"]
arquivos: [internal/log/]
---

# Teste da tabela de vereditos com chaves que diferem no meio

## O que fazer

Achados da revisão da 058 (commit `a330338`). Só testes mudam.

1. **Baixa.** `TestVerdictOfTheWholeKey` (`internal/log/decide_test.go:371`) só usa pares que diferem perto do início ou no
   último byte. Se `internal/log/encode.go:158` comparar só os 32 primeiros e os 32 últimos bytes da chave, o pacote
   inteiro passa. Acrescente um par longo, de mesmo comprimento e vereditos opostos, que difira só no meio, como
   `pad + "_pin_" + pad` e `pad + "_pie_" + pad`.
2. **Baixa.** Os comentários de `TestLargeRecordStack` (linhas 383 e 404) dizem "up to about 2 KiB". Foram medidos até
   4.096 B em macOS e 3.932 B em Linux sem o defeito, e no mínimo 14.254 B com ele. Parte das goroutines reaproveita
   pilha já contada, e o valor pode chegar a 0. Corrija o texto.

## Critérios de aceite

- [ ] A mutação do item 1 reprova em `TestVerdictOfTheWholeKey`, com e sem detector de corrida.
- [ ] Os comentários correspondem às medições. Nenhuma asserção nem limite muda.
- [ ] Definition of Done (specs/002) atendida
