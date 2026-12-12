---
id: "029"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/, docs/cli.md, CHANGELOG.md]
---

# Mensagem final dos logs e achados da revisão da tarefa 025

Achado da revisão da tarefa 020 (commit `86cd209`), de severidade baixa, em `cmd/udns-server/serve.go` (linhas
251-256).

## O que fazer

1. A mensagem "N records dropped" do encerramento soma só os descartados dos destinos: não inclui os falhos nem os
   descartes das filas de entrada, e conta o mesmo registro uma vez por destino. Com stdout e `service.log` travados e
   syslog remoto sem rota, 4 registros se perderam em 3 destinos e a mensagem disse "8 records dropped".
   `docs/cli.md` promete que os registros perdidos são contados e reportados. A mensagem passa a dizer, sem somar
   coisas diferentes: quantos registros não entraram nas filas, e, por destino com perda, quantos foram descartados e
   quantos falharam. Os números são os de `Stats()`, acumulados desde a partida; `docs/cli.md` descreve o formato.

2. O caminho do arquivo de configuração (`--config` ou `UDNS_CONFIG`) aparece sem filtro nas mensagens, na origem de
   cada chave e nos avisos: um caminho com quebra de linha ou ESC falsifica uma linha na saída em texto. Regra
   (D-0053): um caminho de configuração com caractere de controle é recusado, sem ser mostrado, com o código de erro
   de uso para `--config` e o de configuração inválida para `UDNS_CONFIG`. Vale para `serve`, `config check` e os
   demais comandos que leem a configuração.

## Achados da revisão da tarefa 025 (commit `c642f6b`), todos de severidade baixa

3. Um SIGHUP durante a espera da mensagem de falha de partida mata o processo por sinal (status 129), sem mensagem:
   `startErrorf` com `sigs == nil` (`serve.go:374-381`) só assina SIGTERM e SIGINT. Vale para configuração inválida,
   pasta de logs sem escrita, `serve --bogus` e `serve extra`. specs/016 define o SIGHUP como releitura e o código 1
   para falha de partida: o `serve` trata o SIGHUP desde o primeiro passo, e na falha de partida ele não muda nada.
   O teste usa o processo real.
4. Com perfil de compilação inválido, a mensagem morre por SIGPIPE quando o leitor da saída de erro fechou
   (`main.go:138-144`); `docs/cli.md` diz que todo comando sai com código 1.
5. Falha de partida com a saída padrão e a de erro travadas, sem sinal, leva 10,7 s (5 s da mensagem, 5 s dos logs,
   0,5 s do aviso, 0,2 s dos logs). Não viola specs/016, porque o prazo conta a partir do sinal, mas `docs/cli.md`
   cita só a espera de 5 s: descrever o teto real.
6. Os tempos de encerramento em `docs/cli.md` estão 0,2 s abaixo do medido (5,7 s e 7,7 s): falta a espera de 200 ms
   dos logs (`abortGrace`).
7. `TestProcessShutdownStuckStdout` (`process_test.go:272`) exige no stderr do filho uma mensagem que só aparece se a
   escrita rodar dentro de 0,5 s: tirar a asserção do teste de processo; `TestServeStuckStdout` já a cobre de forma
   determinística.
8. Restos de prazo curto nos testes: `serve_test.go:417` e `process_test.go:463` (o leitor volta depois de 1 s, com
   folga de 4 s; no teste em processo, `startWait` longo); `process_test.go:413-415` (`stdoutCounters` com o `ok`
   descartado); `serve_test.go:88` (limite de 5 s do cliente HTTP); `helpers_test.go:112` (`freePort`: a porta pode ser
   tomada entre a escolha e o uso).
9. O exemplo do `config check` em `docs/cli.md` mostra `config.yaml:3:9`; o binário informa a coluna da chave (`3:3`).
10. `TestProcessShutdown/SIGTERM` (`process_test.go:217`) reprova de vez em quando no `make check`: o stderr do filho
    traz `error: coverage meta-data emit failed ... rename ... no such file or directory`. Os filhos rodam em
    paralelo, herdam o mesmo `GOCOVERDIR` do binário de teste com cobertura e disputam o mesmo arquivo; o teste exige
    stderr vazio. Cada filho recebe uma pasta de cobertura própria, sem perder a cobertura medida; confirmar a causa
    antes de corrigir.

## Critérios de aceite

- [ ] Teste com destinos travados e com destino que falha: a mensagem confere com `Stats()`, destino por destino.
- [ ] Sem perdas, nenhuma mensagem.
- [ ] Os itens 3 e 4 têm teste com o processo real que falhava antes.
- [ ] `go test -race -shuffle=on -count=10 ./cmd/udns-server/` passa em macOS; em Linux, com menos repetições.
- [ ] O caminho com `\n` e ESC não aparece em nenhuma saída, em texto ou em `--json`.
- [ ] Definition of Done (specs/002) atendida.
