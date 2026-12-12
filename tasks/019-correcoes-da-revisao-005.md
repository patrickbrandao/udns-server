---
id: "019"
status: aberta
responsavel:
reservada-em:
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/, internal/metrics/, docs/cli.md, docs/metrics.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 005

Achados da revisão do commit `4ea3d5a`. O primeiro é de severidade alta: quebra o critério de specs/016 e specs/003
de encerrar em até 10 segundos. Não altere `cmd/udns-server/deps_test.go` nem `deps_graph_test.go`.

## O que fazer

1. **Alta.** Com a saída padrão e a saída de erro no mesmo pipe travado (`serve > fifo 2>&1` com um leitor que não lê;
   é o caso de `2>&1 | ...` e do journald), o processo nunca encerra depois do SIGTERM: `flushLogs` e `startWatchdog`
   (`serve.go`) escrevem na saída de erro de forma bloqueante, e o vigia fica preso antes de `sys.exit`. Nenhuma
   escrita na saída de erro pode atrasar o encerramento: o vigia encerra o processo no prazo mesmo que a mensagem não
   saia. O teste de processo cobre stdout e stderr no mesmo pipe travado, e mede o tempo.
2. **Média.** Um pipe de saída quebrado (leitor que sai) mata o processo por SIGPIPE, com código 141, sem descarga
   dos logs, inclusive quando o processo pai ignora SIGPIPE. Regra (D-0053): o servidor ignora SIGPIPE; a escrita
   devolve erro, o destino conta a falha (`udns_log_destination_failed_total`) e o servidor continua. Teste de
   processo: leitor que lê uma linha e sai, depois SIGHUP e SIGTERM; o processo encerra com código 0.
3. **Baixa.** `escapeLabel` (`internal/metrics`) deixa passar UTF-8 inválido em valor de rótulo, e a exposição inteira
   fica inválida (`promtool check metrics` recusa). Trocar cada byte inválido por U+FFFD.
4. **Verificar.** No SIGHUP com os segredos trocados no arquivo, a revisão viu só `configuration reloaded`, sem o
   aviso de que a mudança exige reinício. Confirmar por execução. Se for o caso, a chave secreta alterada entra na
   lista de chaves que exigem reinício, pelo nome e nunca pelo valor.

## Critérios de aceite

- [ ] Cada item tem teste que falhava antes da correção.
- [ ] `docs/cli.md` descreve o comportamento real do encerramento e do SIGPIPE.
- [ ] Definition of Done (specs/002) atendida.
