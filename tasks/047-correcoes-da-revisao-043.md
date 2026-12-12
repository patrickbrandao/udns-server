---
id: "047"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/, internal/config/, docs/cli.md, docs/configuration.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 043

A revisão da 043 (`c7eff04`) aprovou a entrega, com quatro achados baixos. Scripts e saídas em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev043-work/` (`hupafter.py`, `mut.py`, `mut.txt`, `ycases.py`).

## Achados

1. **`docs/cli.md` promete o que o processo não faz.** O texto novo diz que um `SIGHUP` depois do primeiro
   `SIGTERM`/`SIGINT` não muda o encerramento. Medido: um SIGHUP enviado logo depois do SIGTERM é atendido antes
   do encerramento em 52 de 60 execuções (macOS) e 46 de 48 (Linux): acontece uma releitura, o nível de log novo é
   aplicado e só então vem `stopping` (atraso de até 334 ms com a configuração de 835 KB). O código de saída é
   sempre 0, e não há releitura depois de `stopping`. O comportamento é anterior à 043; a frase é que é nova.
2. **Testes que travam em vez de reprovar.** Com o defeito presente, `TestServeInterruptedStart`
   (`start_test.go:451`) e `TestStartErrorWrittenAfterStop` ficam presos até o tempo limite do `go test`:
   mutação `interrupted` sem exigir o pedido → `panic: test timed out`; `parked` com capacidade 0 → o `notify`
   falso faz envio bloqueante; `writeTo` sem o `case <-stop` → espera de 1 hora no caso `stuck`.
3. **Mutação sobrevivente em `internal/config/load.go`** (bloco `if v.secretFile != ""` de `setFrom`):
   `given := ""` (conferir só o caminho resolvido, nunca o texto dado) passa nos testes. Falta um caso em que o
   texto dado e o caminho resolvido diferem (por exemplo `a<ZWJ>/../pw`).
4. **`%YAML 1.1` sem `---`.** `%YAML 1.1\ndata_dir: ...` (diretiva no início, sem `---`) e `---\n%YAML 1.1\n...`
   são recusados com a mensagem genérica de sintaxe, e não com a mensagem de diretiva; `docs/configuration.md`
   não diz que o `---` é obrigatório depois da diretiva. Nenhuma entrada passou a ser aceita.

## O que fazer

1. Ou o processo passa a cumprir a frase (um SIGHUP que chega depois do pedido de encerramento não causa
   releitura), ou a frase é corrigida para o que se mede. Preferência: cumprir, se for possível sem depender de
   tempo (por exemplo, conferindo o pedido de encerramento imediatamente antes de iniciar a releitura e antes de
   aplicar o resultado); o que não for possível garantir (os dois sinais entregues pelo sistema fora de ordem,
   com o SIGHUP visto antes de o SIGTERM existir para o processo) fica dito na documentação. O código de saída e
   o prazo de 10 s não mudam.
2. Os testes citados reprovam com mensagem, em tempo limitado (segundos), quando o defeito existe: as três
   mutações do achado 2 têm de terminar em falha, não em tempo esgotado do pacote.
3. Caso de teste para o achado 3; a mutação morre.
4. Mensagem específica para a diretiva sem `---` e para a diretiva depois de `---`, e a documentação diz a forma
   aceita. Nenhuma entrada antes recusada passa a ser aceita.

## Critérios de aceite

- [ ] `hupafter.py` (ou equivalente) em macOS e Linux: o resultado confere com o que `docs/cli.md` diz.
- [ ] As mutações dos achados 2 e 3 morrem por falha de teste em menos de 60 s por pacote.
- [ ] Os 544 arquivos de configuração das revisões anteriores: nenhum passa a ser aceito; mudam só as mensagens
      do achado 4.
- [ ] `go test -race -shuffle=on ./cmd/udns-server/ ./internal/config/` em macOS e Linux, e com `-cpu 1`.
- [ ] As provas valem no commit entregue.
