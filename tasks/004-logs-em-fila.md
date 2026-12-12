---
id: "004"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-11
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: ["001"]
arquivos: [internal/log/]
---

# Logs em fila

## O que fazer

1. Implementar a fila geral e a de segurança, com thread própria de descarga e contagem de descartes.
2. Implementar os quatro destinos, cada um com a própria fila de saída: arquivo com rotação, syslog local, syslog
   remoto (UDP, TCP e TLS) e saída padrão.
3. Implementar o formato JSON e a descarga no encerramento.

O pacote recebe as opções por parâmetro e não importa `internal/config`. Registro de consultas e modo debug ficam
para quando houver DNS.

## Critérios de aceite

- [ ] Escrever na fila não bloqueia, com qualquer destino travado; o teste mede o tempo.
- [ ] Registros de segurança não se perdem com a fila geral cheia.
- [ ] A rotação respeita tamanho e idade, com relógio simulado.
- [ ] Um teste de desempenho registra o custo por evento e as alocações.
- [ ] Definition of Done (specs/002) atendida.
