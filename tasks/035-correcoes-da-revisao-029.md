---
id: "035"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: ["034"]
arquivos: [cmd/udns-server/, internal/config/, docs/cli.md, docs/configuration.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 029

Achados da revisão do commit `d92c873`. Os 10 itens da tarefa 029 estão entregues e não há falha de segurança
aberta. O item 1 é de severidade média e já existia antes da 029. O `config check` lento com valor longo está na
tarefa 034.

## O que fazer

1. **Média.** `serve.go` (`startMetrics`, `lc.Listen` com contexto sem prazo): com `metrics.listen` em nome de host
   e DNS sem resposta, o SIGTERM recebido na partida só é atendido quando a resolução termina: 19,05 s depois do
   sinal com dois resolvedores, 9,04 s com um (Linux, `docker run --dns 10.255.255.1 --dns 10.255.255.2`,
   `UDNS_METRICS_LISTEN=metrics.example.test:9153`). specs/016 pede o encerramento em até 10 segundos. Toda espera
   da partida (resolução de nome, abertura de escuta, abertura de destino de log) passa a ser interrompida pelo
   sinal de encerramento; o processo sai em até 10 s depois do sinal em qualquer momento a partir da assinatura dos
   sinais. Teste sem depender de DNS real (resolvedor ou escuta substituíveis no teste).
2. **Baixa.** `serve.go` (`signalBuffer = 8`, canal único): um SIGTERM logo depois de uma rajada de SIGHUP se perde
   quando a releitura é lenta (9 SIGHUP a cada 2 ms com configuração de 835 KB: o processo seguia de pé 12 s depois
   do SIGTERM). O sinal de encerramento nunca pode ser descartado por causa de SIGHUP pendentes: canais separados,
   e SIGHUP repetidos se fundem numa releitura só.
3. **Baixa.** `docs/cli.md` (seção `serve`) e `CHANGELOG.md` afirmam que o SIGHUP nunca encerra o processo "from its
   first step". Há uma janela entre o exec e a assinatura dos sinais (até 20 ms no macOS e 12 ms no Linux, medidos)
   em que o SIGHUP mata. O texto passa a dizer isso; o `CHANGELOG.md` só recebe acréscimo.
4. **Baixa.** `process_test.go:516-518` (`TestProcessBrokenPipe/stdout`) exige no stderr do filho o relatório de
   perdas, que só aparece se a escrita rodar dentro de `stderrWait` (0,5 s): mesma classe de asserção que a 029
   tirou de `TestProcessShutdownStuckStdout`.
5. **Baixa.** Outros pontos sensíveis a tempo: `logreport_test.go:74` (lê `e.stderr` logo depois de `flushLogs`,
   que espera só 0,5 s; asserções em `:95`, `:111`, `:127`); `process_test.go:620` e `:642` (`sighupDelay` de 1 s
   entre o marcador e o SIGHUP: esperar por um fato, não por tempo).
6. **Baixa.** A gravação dos logs ao mesmo tempo que a espera da mensagem (`serve.go:177-183`, item 5 da 029) não
   tem teste: voltar o trecho para a forma em sequência não reprova nada.
7. A linha `queue general: N not queued` só tem teste de unidade. Acrescentar teste com o processo real, se der
   para provocar sem laço de carga (por exemplo com a capacidade da fila substituível no binário de teste).
8. Teste instável, visto na revisão da 032 com a máquina carregada (Linux, dentro do `make check`):
   `TestServeStartErrorStuckStderr/logs_cannot_start_SIGINT (30.10s)`, `serve_test.go:496: serve did not stop`,
   semente `-test.shuffle 1797057429206071469`. A segunda execução passou. Achar a causa: prazo curto do teste ou
   espera real que não é interrompida pelo sinal (mesma classe do item 1).
9. Lacuna da tarefa 034 (D-0053, "Caracteres invisíveis nos valores"): um U+FEFF escrito como escape num valor
   entre aspas (`"\uFEFF"`), ou vindo de uma variável `UDNS_*`, não é recusado; num valor não secreto ele
   apareceria, invisível, no `config check`. U+FEFF e os demais caracteres invisíveis de formato (U+200B a U+200D,
   U+2060, U+00AD, U+180E) entram na lista de caracteres recusados em valores não secretos, venham do arquivo, de
   um escape ou de uma variável. Segredos continuam fora da regra dos caracteres; a regra da marca de ordem de byte
   nos arquivos de segredo não muda.

## Critérios de aceite

- [ ] Cada item tem teste que falhava antes, sem asserção de relógio.
- [ ] Medida com o binário, em macOS e Linux: tempo do sinal ao fim com `metrics.listen` em nome que não resolve.
- [ ] Definition of Done (specs/002) atendida.
