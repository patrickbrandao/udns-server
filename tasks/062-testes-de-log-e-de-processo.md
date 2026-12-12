---
id: "062"
status: em-andamento
responsavel: agente dados (opus)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [internal/log/, cmd/udns-server/]
---

# Lacunas nos testes de log e de processo

## O que fazer

Achados das revisões da 058 (commit `a330338`) e da 061 (commit `142004f`). No produto só muda comentário, salvo defeito
encontrado no caminho.

1. **Média.** `tryStartChild` (`cmd/udns-server/process_test.go:236`) aceita o `/readyz` de qualquer servidor na porta que
   `freePort` (`helpers_test.go:281`) escolheu. Com outro servidor nessa porta, o `SIGTERM` chega antes de o filho tratar
   sinais, e `TestProcessShutdownStuckFile` falha em centésimos de segundo, o sintoma das falhas históricas da 061. O
   teste confirma que quem respondeu é o próprio filho; se não for, trata como porta ocupada e tenta outra.
2. **Baixa.** `TestProcessShutdownStuckFile` não verifica o aviso `log records lost: destination file`, só o mostra no
   diagnóstico. E os limites de tempo dos `TestProcessShutdownStuck*` usam a constante do produto: com
   `ulog.FlushTimeout` em 1 s, os três passam. Verifique o aviso, com a quantidade, e cobre por extenso os 5 s da spec.
3. **Baixa.** `TestVerdictOfTheWholeKey` (`internal/log/decide_test.go:371`) só usa pares que diferem perto do início ou no
   último byte. Se `internal/log/encode.go:158` comparar só os 32 primeiros e os 32 últimos bytes, o pacote passa.
   Acrescente um par longo, de mesmo comprimento e vereditos opostos, que difira só no meio, como `pad + "_pin_" + pad` e
   `pad + "_pie_" + pad`.
4. **Baixa.** Os comentários de `TestLargeRecordStack` (linhas 383 e 404) dizem "up to about 2 KiB". Foram medidos até
   4.096 B em macOS e 3.932 B em Linux sem o defeito, e no mínimo 14.254 B com ele. Parte das goroutines reaproveita
   pilha já contada, e o valor pode chegar a 0.
5. **Baixa.** O comentário de `received` (`internal/log/output.go:126`) não cobre `abandon` (`logger.go:769`), que soma sem
   fila nem descarte até o `settle`.

## Critérios de aceite

- [ ] Com outro servidor na porta escolhida, os testes de processo tentam outra porta e passam; sem a proteção, falham.
- [ ] `ulog.FlushTimeout` em 1 s e a retirada do aviso de perda reprovam em `TestProcessShutdownStuckFile`.
- [ ] A mutação do item 3 reprova em `TestVerdictOfTheWholeKey`, com e sem detector de corrida.
- [ ] Nenhuma asserção é afrouxada e nenhum limite aumenta. Os comentários correspondem às medições e ao código.
- [ ] Definition of Done (specs/002) atendida
