---
id: "053"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/, docs/cli.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 051

A revisão da 051 (`20b832d`) aprovou a entrega (nenhuma asserção removida, nenhuma reprovação sob carga, 13
mutações mortas por falha, `make check` passou) com um achado médio e três baixos. Material em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev051-work/` (`lvl3.py`, `syslog.py`, `mut051.py`).

## Achados

1. **Média — evento normal sai com nível `error` ou `warn`** (`serve.go:384-385`, `docs/cli.md:146-148`): com
   `log.level: error`, um SIGHUP sem mudança alguma gera
   `{"level":"error","msg":"configuration reloaded","log_level":"error"}`; no syslog remoto, severidade 3
   (`<27>`). Vale para os SIGHUP periódicos que as specs preveem (certificado, proxies confiáveis): alertas por
   nível disparam com um evento normal. O texto da tarefa 051 ("toda releitura aplicada deixa um registro,
   qualquer que seja o nível") estava errado: `log.level` é o filtro do operador.
   **Decisão (D-0053, "Registro da releitura"):** o registro `configuration reloaded` é sempre de nível `info` e
   sai quando o nível anterior OU o novo o admite; com os dois acima de `info` não há registro.
2. **Baixa — `CHANGELOG.md:184-185`** não diz o que mudou no nível do registro. Resolve-se com o achado 1.
3. **Baixa — `TestNewSystemHasNoTestHooks` deixa passar dois casos** (`signals_test.go:457-479`): gancho definido
   em `run()` depois de `newSystem` (mutação F) e gancho que não é função, por exemplo um canal (mutação E).
   Reprodução: `python3 -I rev051-work/mut051.py <cópia limpa> <pasta> 11 12`.
4. **Baixa — a mensagem de `TestProcessShutdownStuckFile` só decide a causa se o leitor da FIFO aparecer antes
   do SIGTERM** (`process_test.go:392-400`): os contadores são lidos só antes do sinal.

## O que fazer

1. O registro `configuration reloaded` volta a ser sempre `info`: escrito antes de o nível subir acima de `info`
   (info→warn, debug→error) e depois de o nível descer (warn→info, error→debug); com nível anterior e novo acima
   de `info` (warn→warn, warn→error, error→warn, error→error), nenhum registro. Exatamente um registro nas
   outras 12 combinações, com `log_level` igual ao nível novo. A releitura descartada e a inválida ficam como
   estão. `docs/cli.md` diz a regra e diz como o operador confirma a releitura quando o nível exclui `info` (a
   ausência de `configuration not reloaded`, que é `error`). Linha do `CHANGELOG.md` corrigida (a 0.0.1 não foi
   publicada: corrija a linha da 051 em vez de acrescentar outra que a contradiga).
2. O teste dos ganchos cobre o que o processo real usa: o `system` que `run()` (ou `main`) entrega ao serviço
   tem todos os ganchos de teste no valor zero, sejam funções, canais ou outro tipo; campo novo de `system`
   obriga a classificá-lo. As mutações E e F morrem por falha.
3. A mensagem de falha de `TestProcessShutdownStuckFile` traz também o que se sabe ao FIM (o relato de perdas na
   saída de erro e, se o processo ainda responder, os contadores), de modo que um leitor que apareça depois do
   SIGTERM seja distinguível.

## Critérios de aceite

- [ ] `lvl3.py` (ou equivalente) em macOS e Linux: 12 combinações com um registro `info`, 4 sem registro; no
      syslog remoto, severidade 6.
- [ ] As mutações E e F, "nível do registro = nível em uso" e "registro depois de baixar o nível" morrem por
      falha de teste em menos de 60 s.
- [ ] `go test -race -shuffle=on ./cmd/udns-server/` em macOS e Linux, e com `-cpu 1`; `make check` no commit
      entregue, depois do último rebase.
