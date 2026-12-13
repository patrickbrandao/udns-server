---
id: "105"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [test/compare/, test/crash/, test/check/selftest-compare.sh, scripts/check-fuzz.sh, scripts/check-compare.sh, docs/development.md, CHANGELOG.md]
---

# Vigilância da comparação, do fuzzing e da interrupção

Achados da revisão da 096 (`893ef4b`, aprovada com ressalvas). Nenhum defeito do produto. As linhas citadas são desse commit.

## O que fazer

1. **Média, `check-fuzz.sh` apaga fora do cache da verificação** (`:180-186`, `:211-212`): aceita qualquer `GOCACHE` com `/go-` no caminho. Com
   o `GOCACHE` padrão do usuário e chamada direta, limparia `~/Library/Caches/fuzz` ou `~/.cache/fuzz`. Aceitar só o cache que
   `check-cache.sh` escolhe e recusar o resto, sem apagar nada.
2. **Média, memória no fuzzing** (`:28`, `:40-56`, `:95`): com minimização de 1 s, o Go troca o processo a cada entrada nova, e a medição
   recomeça. Em Linux, um vazamento de 64 KiB por execução passou em 1 de 3 tentativas. Medir de um modo que não dependa da vida do
   processo, como repetir o corpus em um processo só e comparar o heap.
3. **Média, resposta UDP repetida passa** (`ask.go:205-213`, `:261-268`): mensagem que não responde à consulta pendente é descartada em
   silêncio. Contar e reprovar acima de zero, para o nosso servidor.
4. **Baixa, atraso e perda** (`ask.go:21`, `:29`): mostrar a maior espera e limitar quantas respostas demoram; reduzir a folga de 3
   repetições em UDP, porque nenhuma execução sem defeito precisou dela.
5. **Baixa, perguntas que faltam** (`questions.go:15`, `:45-50`): DO por TCP em resposta sem erro; tipos RRSIG e NSEC. Importam na F2, com DNSSEC.
6. **Baixa, conexão sem uso:** o fechamento em 10 s não é conferido pela comparação, e o `CHANGELOG.md` diz que é. Conferir, ou corrigir o
   texto.
7. **Baixa, parada por memória:** um alvo rápido chega a 2,4 GiB antes da parada; a entrada não é guardada; sobra um `sleep 10` (`:71`).
8. **Baixa, diagnóstico** (`compare.go:125`): a primeira repetição em TCP encerra tudo sem mostrar a resposta que causou o fechamento.
9. Ajustar as frases de `docs/development.md` sobre memória e sobre a espera de 20 s ao que o teste entrega.

Da revisão da 101 (`0559d29`, aprovada com ressalvas), em `test/crash`. As linhas são desse commit:

10. **Média, reserva anulada por exclusão sem mínimo** (`run.go:68-90`, `script.go:435-445`): a exclusão ou recriação que anula alterações
    em reserva ocorre de 0 a 2 vezes por execução para contas. Sem o `DELETE FROM reserve ... account_created < ?` de
    `internal/store/apply.go:610`, 600 interrupções passaram. Fazer o roteiro passar por ali com frequência, para zona e para conta,
    com mínimo para cada uma.
11. **Média, histórico e tipos de item fora do teste** (`check.go:161-185`, `tables.go:27-34`): comparar também `change.previous`,
    `change.seen`, `change.displaced`, `batch.source` e `batch.time`, e incluir no roteiro permissão, chave TSIG, servidor do grupo,
    CNAME e conjunto que fica sem efeito (`active`). Incluir a reserva cheia e a reposição, se o custo couber.
12. **Baixa, mínimos que dependem do tempo da máquina** (`run.go:161`): "antes da recuperação do log" deu 5 de 5 exigidos em uma execução,
    com 735 interrupções. Um mínimo não pode reprovar sem defeito em máquina lenta: buscar o ponto até alcançá-lo, ou só relatar.
13. **Baixa, recusas somadas** (`script.go:570-592`): só a recusa por item que não existe acontece depois de gravar uma parte. Contar cada
    motivo, com mínimo próprio para esse.
14. **Baixa, texto** (`docs/development.md:519`): dizer o que é comparado de `batch` e `change` depois do item 11.

## Critérios de aceite

- [ ] Com `GOCACHE` de outra pasta, nada é apagado, com teste.
- [ ] O vazamento de 64 KiB por execução é acusado em 5 de 5 tentativas, no macOS e em Linux.
- [ ] Respostas repetidas, `DO` desligado por TCP e REFUSED para RRSIG são acusados, com caso próprio no autoteste.
- [ ] São acusados, cada um sozinho: exclusão de conta que não limpa a reserva; `previous` nulo; `seen` zerado; `displaced` sempre 1; `source`
      ou `time` errado; exclusão de zona que deixa chave TSIG e permissão.
- [ ] `make crash` continua em poucos minutos e passa em três execuções seguidas sem defeito plantado.
- [ ] Definition of Done (specs/002) atendida
