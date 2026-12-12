---
id: "029"
status: aberta
responsavel:
reservada-em:
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/, docs/cli.md, CHANGELOG.md]
---

# Mensagem final dos registros de log perdidos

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

## Critérios de aceite

- [ ] Teste com destinos travados e com destino que falha: a mensagem confere com `Stats()`, destino por destino.
- [ ] Sem perdas, nenhuma mensagem.
- [ ] O caminho com `\n` e ESC não aparece em nenhuma saída, em texto ou em `--json`.
- [ ] Definition of Done (specs/002) atendida.
