---
id: "025"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [cmd/udns-server/]
---

# Teste do `serve` instável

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
   contêiner) e corrigir todos. Só os arquivos de teste mudam.

## Critérios de aceite

- [ ] Com a máquina carregada (várias execuções em paralelo), 2000 execuções de `TestServe` sem falha; o pacote
      inteiro passa com `go test -race -shuffle=on -count=10`, em macOS e em Linux.
- [ ] Definition of Done (specs/002) atendida.
