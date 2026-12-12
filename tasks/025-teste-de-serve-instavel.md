---
id: "025"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [cmd/udns-server/, internal/config/hardening_test.go, docs/cli.md, CHANGELOG.md]
---

# Teste do `serve` instável e achados da revisão da tarefa 019

Achado da revisão do commit `bcb5cc9` (tarefa 015), de severidade média: `TestServe`
(`cmd/udns-server/serve_test.go`) lê a saída padrão logo depois das requisições HTTP, sem esperar o registrador
assíncrono escrever `started` e `configuration warning`. Falhou num `make check` do revisor
(`-test.shuffle 1797045973868383000`: `started record: map[]` e `configuration warnings are not logged`) e, com a
máquina carregada, em 4 de 980 execuções. specs/002 pede um `make check` confiável antes de cada envio.

## O que fazer

1. `TestServe` espera cada registro por estado observável (a linha aparecer na saída), com prazo folgado só como
   rede de segurança, em vez de ler a saída uma única vez.
2. Procurar o mesmo padrão nos outros testes de `cmd/udns-server` (leitura única de saída ou de arquivo de log logo
   depois de um evento, `time.Sleep` como sincronização, prazo curto demais para máquina carregada ou para Linux em
   contêiner) e corrigir todos.

Achados da revisão do commit `b1510c6` (tarefa 019), todos de severidade baixa. O critério de encerrar em até 10 s
foi provado em todos os cenários (pior caso real: 7,5 s; vigia forçado: 9,75 s).

3. A causa de uma falha de partida se perde com a saída de erro lenta: com `UDNS_LOG_LEVEL` inválido e stderr num pipe
   cheio, o processo sai com código 1 em 0,52 s; se o leitor volta 1 s depois, a mensagem não chega. `docs/cli.md`
   promete a mensagem. Na partida não há prazo de encerramento correndo: a mensagem de falha de partida espera até
   5 s pela saída de erro (um SIGTERM nesse intervalo encerra na hora).
4. Erro de uso do `serve` (`serve --bogus`, `flagSet.parse` em `main.go`) ainda escreve na saída de erro de forma
   bloqueante: com stderr travado, o processo fica preso. Passa pela mesma escrita com espera limitada do item 3.
5. `docs/cli.md` diz "about 5.5 seconds" para o encerramento com a saída de erro travada; com conexões HTTP pendentes
   em `/metrics` são 7,5 s. Corrigir o texto, com os dois números.
6. O aviso de reinício no SIGHUP compara também a posição (linha e coluna) de cada chave: acrescentar um comentário no
   topo do arquivo faz o aviso listar todas as chaves, inclusive os segredos. Comparar o valor e o tipo de origem
   (arquivo ou variável), não a posição.

Pendências da entrega da tarefa 021 (commit `a6ef214`):

7. `docs/cli.md` (exemplo de saída do `config check`, perto das linhas 93 e 94) ainda mostra o formato antigo das
   mensagens (`dns.listn: unknown key`, `unknown log level "loud"`). Atualizar com a saída real do binário.
8. `healthcheck.go` (linhas 129 e 132) repete o valor de `metrics.listen` na mensagem. Pela regra de D-0053
   ("Mensagens da configuração sem valores"), citar a chave, não o valor.
9. `TestLongPeerListIsLinear` (`internal/config`) reprova por tempo com a máquina carregada (11,3 s contra o limite de
   10 s; isolado leva 2 s). Provar a linearidade sem asserção de relógio (contagem de operações, ou razão entre dois
   tamanhos com folga larga). Só o arquivo de teste muda; se o teste estiver em outro arquivo de `internal/config`,
   altere só a função do teste.

## Critérios de aceite

- [ ] Com a máquina carregada (várias execuções em paralelo), 2000 execuções de `TestServe` sem falha; o pacote
      inteiro passa com `go test -race -shuffle=on -count=10`, em macOS e em Linux.
- [ ] Os itens 3, 4 e 6 têm teste que falhava antes.
- [ ] Definition of Done (specs/002) atendida.
