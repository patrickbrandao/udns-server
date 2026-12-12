---
id: "051"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/, docs/cli.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 047

A revisão da 047 (`a4d9ef3`, `d1d482c`) aprovou a entrega (releitura descartada sem efeito em 320 execuções,
nenhuma releitura legítima perdida, nenhum cenário acima de 10 s, 13 execuções do pacote sob carga sem
reprovação) com quatro achados baixos. Material em
`/private/tmp/claude-502/s/629229712361/scratchpad/rev047-work/` (`mut047r.py`, `lvl.py`, `beh.py`, `hup-*.txt`).

## Achados

1. **`TestWaitStopOvertakesReload` trava em vez de reprovar** (`signals_test.go:245`): `s.wait(nil)` é chamado
   sem `endLimit`. Com a conferência depois da leitura trocada por `continue`, com a mesma troca depois de tirar
   o SIGHUP, ou sem a chamada de `hupTaken`: `panic: test timed out` (2 a 5 minutos).
   Reprodução: `python3 -I rev047-work/mut047r.py <cópia limpa> <pasta de trabalho> 7 21 22`.
2. **Números otimistas em `docs/cli.md:88` e `:92-93`:** "up to 0.5 seconds for a configuration file of 800 KB"
   (medido: 703 e 632 ms em macOS, 548 ms em Linux) e "1 of 200 on Linux" (medido: 5 de 200).
3. **`configuration reloaded` some quando o nível novo é `warn` ou `error`** (`serve.go:380-381`,
   `docs/cli.md:146`; anterior à 047): `SetLevel` vem antes do `Info`, e a documentação diz que o registro sai
   com o nível em uso. O operador fica sem confirmação da releitura.
4. **`portTaken` pode travar** (`process_test.go:163`, com `TestProcessShutdownStuckFile`, `:369`; por leitura):
   se a porta de `freePort` estiver tomada, `portTaken` faz `os.ReadFile` de `logs/service.log`, que nesse teste é
   um FIFO sem escritor: a abertura bloqueia para sempre.
5. **O gancho `hupTaken` em produção não tem teste:** definir o gancho em `newSystem` (por exemplo com uma função
   que dorme 50 ms) passa em todos os testes.
6. **`TestProcessShutdownStuckFile` falhou uma vez em 0,80 s** com a máquina carregada (antes da 047; não
   reproduzido em 20 + 13 execuções). O teste depende de o FIFO `service.log` nunca ter leitor; a mensagem da
   falha não ficou registrada e não permite decidir a causa.

## O que fazer

1. `TestWaitStopOvertakesReload` (e qualquer outro teste de `cmd/` que chame `wait`, `run` ou espere um processo
   sem limite próprio: confira todos) reprova com mensagem em segundos. As três mutações morrem por falha.
2. A documentação dá a ordem de grandeza medida, sem contagens que uma série só não sustenta.
3. O registro `configuration reloaded` sai no nível que estava em uso ANTES de o nível novo valer, de modo que
   toda releitura aplicada deixe um registro, qualquer que seja o nível novo; a documentação diz isso. Teste com
   info→warn, info→error, warn→info, error→debug.
4. `portTaken` não lê um FIFO (confere o tipo antes, ou lê com limite de tempo); o teste tenta outra porta.
5. Teste que reprova se algum gancho de teste de `system` estiver definido em produção.
6. Quando `TestProcessShutdownStuckFile` reprovar, a mensagem traz o tempo decorrido, o código de saída, a saída
   de erro do filho e o que foi lido das saídas, para que a próxima ocorrência seja diagnosticável. Leia o teste
   e diga, no relatório, do que ele depende (o que faria o processo sair em 0,8 s).

## Critérios de aceite

- [ ] As mutações dos achados 1 e 5 morrem por falha de teste em menos de 60 s.
- [ ] `lvl.py` (ou equivalente) em macOS e Linux: toda releitura aplicada deixa um registro.
- [ ] `go test -race -shuffle=on ./cmd/udns-server/` em macOS e Linux, e com `-cpu 1`; `make check` no commit
      entregue, depois do último rebase.
