---
id: "061"
status: em-andamento
responsavel: agente dados (opus)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [internal/log/, cmd/udns-server/]
---

# Testes que falham com a máquina carregada

## O que fazer

Dois testes falharam em `bd378b0`, em macOS, com carga média entre 17 e 39, e passaram isolados:

1. `TestProcessShutdownStuckFile` (`cmd/udns-server/process_test.go:397`), em 0,16 s no total. É a segunda vez: a anterior
   foi em 0,80 s. O processo encerrou sem esperar os 5 s de escoamento, ou nem chegou lá. A saída completa se perdeu.
2. `TestOutputQueuesHoldTheirCapacity/general/typical_record` (`internal/log/limits_test.go:566`), em 3,39 s.

Ache a causa de cada um. Pode ser do teste ou do produto: no primeiro, confira se existe um momento em que o `SIGTERM`
chega e o destino de arquivo travado não conta como pendente, com perda de registros sem aviso. Se o defeito for do
produto, corrija o produto.

## Critérios de aceite

- [ ] A causa de cada falha está provada: reproduzida com carga ou forçada com um atraso no ponto suspeito.
- [ ] Depois da correção, nenhuma falha em pelo menos 50 execuções de cada teste com a carga que os reproduzia, em
      macOS, e 20 em Linux.
- [ ] Nenhuma asserção foi afrouxada; um prazo só aumenta se a espera for de uma condição, nunca no lugar dela.
- [ ] Definition of Done (specs/002) atendida
