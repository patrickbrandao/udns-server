---
id: "043"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/, internal/config/, internal/metrics/process_other.go, scripts/check-go-files.sh, docs/cli.md, docs/configuration.md, CHANGELOG.md]
---

# Correções da revisão da tarefa 035

Achados da revisão do commit `7633bce`. A entrega foi aprovada: em `serve` de verdade nenhum cenário passou de 10 s
do sinal ao fim (pior medido: 7,75 s, igual ao documentado); 7353 casos de caractere invisível sem aceitação nem
vazamento; `make check` passou. Material do revisor (fora do repositório; leia e reaproveite):
`/private/tmp/claude-502/s/629229712361/scratchpad/rev035-work/` (`drv.py`, `two.py`, `lost.py`, `more.py`, `inv.py`, `inv2.py`, `path.py`, `it12.py`,
`mut.py`, `win.py`, saídas `sweep-*.txt`, `mut-cmd.txt`).

## O que fazer

1. **Média (anterior à 035).** `serve -h` ou `--help` com a saída padrão em pipe cheio não encerra com SIGTERM nem
   SIGINT (15 s depois do sinal o processo continua): `serve` assina os sinais antes de `fs.parse`, e a ajuda é
   escrita com escrita bloqueante. Regra: depois da assinatura, o processo sai em até 10 s do sinal em qualquer
   caminho, inclusive ajuda, erro de uso e `version`. Confira os demais subcomandos (`config check`,
   `healthcheck`, `version`, ajuda geral) com a saída travada: nenhum pode capturar o sinal e não atendê-lo.
2. **Média (regressão da 035).** Uma falha real da partida é engolida quando o sinal chegou antes
   (`serve.go:171`, `if err != nil && ctx.Err() == nil`): configuração válida de 835 KB, porta de métricas
   ocupada, SIGTERM entre 40 e 150 ms → código 0, saída de erro vazia e nenhum registro de erro (32 de 36); o
   binário anterior dava código 1 com a mensagem (36 de 36). Regra (D-0053, "Saídas do processo"): o pedido de
   encerramento durante a partida só dá código 0 quando a partida foi interrompida PELO pedido (o erro é o
   cancelamento) ou não falhou; uma falha real da partida sai com código 1, a mensagem na saída de erro e o
   registro de erro nos logs, tenha o sinal chegado antes ou não. `docs/cli.md` diz isso.
3. **Baixa.** `writeStderr` (`serve.go:449-472`): com o sinal já recebido, o `select` retorna antes de a goroutine
   escrever, e a única mensagem de uma partida falha se perde com a saída de erro SAUDÁVEL (código 1 com 0 bytes
   em 9 de 56 no macOS, 3 no Linux). A mensagem é sempre escrita quando a saída de erro a aceita; só a espera por
   uma saída TRAVADA é abreviada pelo sinal. Teste determinístico.
4. **Baixa.** Um segundo SIGTERM/SIGINT entre 0,2 e 20 ms depois do primeiro mata o processo pelo sinal em vez do
   código 0 (15 de 210 no macOS, 9 de 168 no Linux, sempre com `stopped` já gravado): `release` faz `signal.Stop`
   antes do `os.Exit`, e o sinal volta ao efeito padrão. Os sinais continuam capturados até o processo sair.
5. **Baixa.** `load.go:800`: um único `%YAML 1.1` fora do lugar (`data_dir: /srv/a\n%YAML 1.1\n`; depois de
   conteúdo; com `---` depois da diretiva) recebe "the %YAML directive is repeated; keep a single one". A mensagem
   diz a causa real (diretiva fora do início do documento), sem repetir conteúdo.
6. **Baixa.** A prioridade do encerramento em `wait` (`serve.go:230-234`) só tem teste probabilístico
   (`TestServeStopAfterSIGHUPBurst`: sem o primeiro `select`, a suíte passou em 1 de 4 execuções). Teste que
   reprova sempre.
7. **Baixa.** `docs/cli.md:72`: "up to 20 ms on macOS and 12 ms on Linux" não é limite (medido com carga: 75 a
   150 ms). O texto passa a dizer que a janela depende da máquina e não dá número como garantia; a recomendação
   (esperar `started` ou o healthcheck) fica.
8. **Baixa.** A tag `!` só é recusada em escalar: `! data_dir: /srv/a`, `log: !` (seção), `--- !` e
   `trusted_proxies: ! [10.0.0.0/8]` continuam aceitos. Recusar `!` em qualquer nó, com a mesma mensagem, desde
   que nenhuma entrada antes recusada passe a ser aceita; `docs/configuration.md` acompanha.
9. **Baixa.** Caracteres invisíveis fora da lista são aceitos e mostrados por `config check` (U+2061 a U+2064,
   seletores de variação, U+115F, U+1160, U+3164, U+FFA0, U+034F, U+17B4, U+17B5, U+180B a U+180F, U+206A a
   U+206F, U+FFF9 a U+FFFB, etiquetas U+E0001...). Regra (D-0053, "Caracteres invisíveis nos valores", texto
   novo): um valor não secreto não pode conter ponto de código ignorável por padrão do Unicode
   (`Default_Ignorable_Code_Point`: formato `Cf`, seletores de variação e `Other_Default_Ignorable_Code_Point`),
   venha do arquivo, de um escape ou de variável; vale também para o caminho da configuração. A lista vem das
   tabelas do pacote `unicode` do Go, não de literais soltos, e um teste percorre a propriedade inteira. Ficam de
   fora, por decisão: marcas combinantes, homógrafos e U+2800; `docs/configuration.md` diz isso. Consequência
   aceita e documentada: um caminho com ZWJ ou ZWNJ (nomes de pasta em persa ou hindi) ou com U+00AD é recusado em
   `--config`, `UDNS_CONFIG` e nas chaves de caminho. Segredos continuam fora da regra. Incoerência a resolver:
   o mesmo caminho é aceito em `UDNS_ADMIN_PASSWORD_FILE` e nas demais chaves `_file` de segredo — o CAMINHO de um
   arquivo de segredo não é segredo e segue a regra dos valores não secretos.
10. Mutações de `cmd/` que sobrevivem por fiação de teste (`BaseContext` sem `WithoutCancel`, `stderrWait` fixo em
    `flushLogs`, `release` sem `endStart`, SIGTERM também no canal de releitura): cada uma ganha teste ou é
    justificada como equivalente no relatório.

Acréscimo (entrega da tarefa 031, commit `fe22838`; enviado por mensagem ao agente em 2026-12-12):

11. `internal/metrics/process_other.go` (`//go:build !unix`) é o único arquivo Go que nenhum alvo verificado
    compila e a única exceção da etapa `orphans`. Remover o arquivo e, no mesmo commit, a linha da exceção em
    `scripts/check-go-files.sh` (só ela). Se a remoção não for trivial, ficam os dois e o agente relata.
12. `TestProcessBrokenPipe/stdout` reprovou uma vez dentro do estágio `test` da imagem com a máquina carregada
    ("the records lost on the broken pipe are not counted…"). Achar a causa e tornar o teste determinístico.

## Critérios de aceite

- [ ] `serve -h`, `serve --help`, erro de uso, `version` e `config check` com a saída travada saem em até 10 s do
      SIGTERM ou do SIGINT, em macOS e Linux.
- [ ] Porta de métricas ocupada com sinal em qualquer instante da partida: código 1, mensagem na saída de erro e
      registro de erro, sempre.
- [ ] Dois sinais de encerramento seguidos: código 0, nunca morte pelo sinal.
- [ ] Nenhum teste novo depende de relógio; os itens 2, 3, 4 e 6 têm teste determinístico que reprovava antes.
- [ ] Os 458 arquivos das revisões 027, 030 e 034 dão o mesmo resultado (nenhuma entrada passa a ser aceita).
- [ ] `make check` passa; Definition of Done atendida.
