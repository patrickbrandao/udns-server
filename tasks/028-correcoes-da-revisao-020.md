---
id: "028"
status: em-andamento
responsavel: sub-agente dados (sessão autônoma)
reservada-em: 2026-12-12
papel: dados
fase: F0
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [internal/log/, docs/logging.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 020

Achados da revisão do commit `86cd209`, todos de severidade baixa. Os itens da tarefa 020 se comportam como
especificado, em macOS e em Linux; nenhuma falha de segurança foi achada.

## Regra (D-0053)

Um arquivo de log nunca é um link simbólico: o servidor abre os arquivos de log sem seguir links, e um link no lugar
de um arquivo de log impede a partida, com código 1. A pasta de logs pode ser um link, por escolha do operador.

## O que fazer

1. `service.log` que é link simbólico é seguido: o servidor cria ou escreve o alvo fora de `data_dir`. Se o alvo tem
   conteúdo, a partida renomeia o próprio link para `service-<data>.log`, e esse link nunca mais entra na conta de
   `max_size` nem expira por `max_age`, porque a varredura só considera arquivos regulares. Aplicar a regra acima à
   abertura, à rotação e à varredura; um link já rotacionado na pasta é removido pela limpeza como qualquer arquivo
   vencido, sem tocar no alvo.
2. `stuck_test.go` (linhas 104-105): o comentário diz que `New` recusa o FIFO sem leitor; a entrega aceita.
   `docs/logging.md` passa a dizer o que acontece com FIFO sem leitor e com link simbólico.
3. O tempo do pacote no `make check` subiu de cerca de 50 s para 124 a 135 s (`TestEntryQueuesHoldTheirCapacity`
   52 s, `TestPerformance` 21 s, `TestMemoryBoundedWithStuckDestination` 21 s, `TestOutputQueuesHoldTheirCapacity`
   15 s, `TestLogNeverBlocks` 13 s). Reduzir sem perder o que cada teste prova e sem voltar a asserção de relógio.
4. `syslogTimeout` (5 s, `syslog.go:29`) é o prazo de produção usado nos testes com soquetes reais
   (`TestRemoteSyslogTCP`, `TestRemoteSyslogTLS`, `TestRemoteSyslogUDP`, `TestLocalSyslog*`,
   `TestBalanceWithEveryDestination`): uma conexão local que leve mais de 5 s com a máquina carregada conta como
   falha e reprova o teste. Os testes que não testam o prazo usam um prazo folgado.
5. A sondagem de escrita da partida (`.write-check-*`) deixa um arquivo vazio se o processo morrer entre criar e
   apagar, e nada o limpa. A partida remove as sobras antigas.
6. `Shutdown` chamado de novo depois de uma chamada que desistiu devolve `nil`, embora haja descartes. Devolver o
   mesmo erro da primeira.

7. Pendência da tarefa 024 (`70da1aa`): as palavras `keys` e `api_keys` ficaram fora da redação por nome, porque
   `cmd/udns-server` registrava um campo de log chamado `keys`; o teste `TestIsSecretKey/keys` está pulado. A tarefa
   029 renomeia esse campo. Depois que a 029 estiver no `main` (o arquivo dela some de `tasks/`), acrescentar `keys`
   à lista de palavras secretas e reativar o teste, conferindo que `go test ./cmd/udns-server/` continua passando. Se
   a 029 ainda não tiver entrado quando o resto estiver pronto, esperar; não entregar com o teste pulado.

## Critérios de aceite

- [ ] Cada item tem teste que falhava antes; os de link rodam em macOS e em Linux.
- [ ] De ponta a ponta: `serve` com `service.log` como link (para arquivo, para pasta, quebrado) sai com 1 e não
      cria nem altera o alvo.
- [ ] Tempo do pacote no `make check` relatado, antes e depois.
- [ ] Definition of Done (specs/002) atendida.
