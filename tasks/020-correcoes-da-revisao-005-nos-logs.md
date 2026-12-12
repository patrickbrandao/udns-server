---
id: "020"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: ["015"]
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 005 nos logs

Achados da revisão do commit `4ea3d5a` cujo comportamento está em `internal/log`.

## O que fazer

1. **Média.** Com a pasta de logs existente e sem permissão de escrita (`chmod 555 data/logs`) e `log.service` com
   `file`, o `serve` inicia sem erro e o único sinal é `udns_log_destination_failed_total`. Se a pasta não pode ser
   criada, a partida já falha. Regra (D-0053): `New` abre cada destino de arquivo na partida e devolve erro quando
   não consegue; falha depois da partida continua contada, sem parar o servidor. A mensagem cita o caminho e o motivo.
   Destinos de rede (syslog remoto) não entram: o servidor inicia com o destino fora do ar.
2. **Baixa.** Quando `Shutdown` desiste no prazo, os registros que ficaram nas filas não entram em `Stats()`: com 428
   registros presos, a mensagem final do `serve` disse "0 records dropped". Antes de `Shutdown` devolver, os registros
   abandonados nas filas contam como descartados, de modo que escritos + descartados = aceitos. Sem mudar a assinatura
   usada por `cmd/udns-server`.
3. **Capacidade da fila geral.** A tarefa 015 pôs um teto de 16 MiB na fila geral; com registros de consulta típicos
   (cerca de 700 bytes contados) cabem perto de 24 mil, menos que os 65536 de specs/014. Regra (D-0053): o teto da
   fila geral é de 64 MiB, para que 65536 registros de até 1 KiB caibam. Um teste enche a fila com 65536 registros de
   consulta típicos e confere que nenhum é descartado por memória. `docs/logging.md` traz os tetos novos e o total com
   todos os destinos travados.

## Critérios de aceite

- [ ] Cada item tem teste que falhava antes da correção.
- [ ] `docs/logging.md` descreve a falha na partida.
- [ ] Definition of Done (specs/002) atendida.
