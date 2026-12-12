---
id: "030"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [internal/config/, docs/configuration.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 027

Achados da revisão do commit `e03f223`, todos de severidade baixa. Não foi achado caminho, em configuração válida ou
inválida, em que um valor ou segredo apareça onde não deve (110 arquivos pelo binário, 98 tentativas de burlar a
verificação, 40 mil mutações).

## Regra (D-0053)

O valor de uma chave começa na mesma linha da chave, e o item de uma sequência começa na mesma linha do `-`: um valor
escalar escrito na linha de baixo é recusado, como já é o valor escrito na linha de baixo da tag.

## O que fazer

1. A verificação de várias linhas é quadrática numa sequência de fluxo escrita em uma linha só: cada item percorre a
   linha desde o início (`filetext.go`, `offset` e `lineAt`, chamados por item em `load.go`). Com
   `dns:\n  rate_limit_exempt: [192.0.2.1, 192.0.2.1, ...]\n`, o `Load` leva 5,7 s com 64 KB, 26 s com 128 KB e 95 s
   com 262 KB (antes: 11 ms, 26 ms e 181 ms); o limite do arquivo é 1 MiB. Vale para o `config check`, para a partida
   e para o SIGHUP. Tornar linear. `TestLongPeerListIsLinear` passou a chamar `checkRemotes` direto e não cobre mais
   o `Load`: a prova de linearidade passa pelo `Load` inteiro, em todas as formas de lista (vírgulas, bloco, fluxo em
   uma linha e em várias), por contagem de operações.
2. `TestLongPeerListIsLinear` ainda tem asserção de relógio (`hardening_test.go:426` e `:442`, 2 minutos), e
   `loadWithin` (`:125`) reprova se o `Load` passar de 1 segundo. Tirar as asserções de relógio do pacote.
3. Valor escrito na linha de baixo da chave é aceito: `data_dir:\n  password:<M>\n` (`<M>` é um marcador) é
   configuração válida, e `data_dir` passa a valer o texto `password:<M>`. Também `data_dir: # c\n  /srv/x` e o item de lista `-\n  valor`.
   `docs/configuration.md` (linha 87) já lista esse caso entre os recusados. Aplicar a regra acima.
4. Um arquivo em UTF-32 recebe a mensagem que fala em UTF-16: a mensagem cita os dois.
5. `TestProblemsAreLimited` (`hardening_test.go:226-227`) depende do comprimento de `TMPDIR`: a mensagem inclui o
   caminho do arquivo temporário cerca de 100 vezes, e o limite do teste é de 10000 bytes. Com `TMPDIR` de 49
   caracteres passa; de 58, reprova com `error has 10104 bytes`. Reprodução:
   `TMPDIR=<pasta com mais de 55 caracteres>/ go test -count=1 -run '^TestProblemsAreLimited$' ./internal/config`.
   O teste deixa de depender da pasta temporária; avaliar se o limite do tamanho do erro deve valer para o texto sem
   o caminho ou se o caminho deve aparecer uma vez só.

## Critérios de aceite

- [ ] O `Load` do arquivo de 1 MiB com a sequência de fluxo em uma linha termina em tempo comparável ao das outras
      formas; tempos relatados, antes e depois.
- [ ] As entradas do item 3 viram casos de teste que falhavam antes; `deploy/examples/config.yaml` e
      `deploy/dev/config.yaml` continuam válidos, sem aviso novo.
- [ ] Definition of Done (specs/002) atendida.
