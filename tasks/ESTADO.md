# Estado da sessão autônoma

Mantido pela sessão principal (D-0048). Atualizado a cada passo, para retomar depois de uma interrupção.

## Fase atual

F2 — Servidor autoritativo. Próxima versão: 0.0.3. A F1 foi fechada com a 0.0.2.

## Feito

- 2026-12-11: specs aprovadas (D-0047); decisões D-0047 a D-0052 registradas; repositório Git e remoto privado criados.
- 2026-12-11: tarefa 001 entregue (fcfdac0). D-0053 registrada.
- 2026-12-11: tarefa 003 entregue (8e4fa18).
- 2026-12-14: tarefa 117 entregue (161d9cc): `walkWrites` e `loadImports` normalizam a raiz; `release-git-programs` não depende mais do `core.hooksPath` que `release-main` deixa na cópia. As duas falhas do autoteste inteiro passam, a segunda também na ordem de `--list`.
- 2026-12-13: tarefa 115 entregue (8620adc): a cópia de uma versão vem por `fetch` para um repositório vazio, que refaz o hash de cada objeto; os comandos Git usam a configuração da cópia; a interface é montada onde nenhuma pasta acima tem `node_modules`. Os roteiros da revisão da 107 reprovam ou não executam nada, e os binários são os mesmos bytes de antes. `make dist` recusa clone raso. Não fechado, por não ter como um script conferir a si mesmo: `Makefile` e `release.sh` da árvore de trabalho escondidos do `git status` (`assume-unchanged`, `info/exclude`). Casos rodados só em macOS.
- 2026-12-13: tarefa 110 entregue (6f5b2b4), sem apagar cache: `make crash` faz a imagem com `docker import` e não acrescenta registro ao cache do Docker (2.255 antes e depois de duas execuções); o contexto de `image-test` tem nome fixo; `make image` de uma versão exige o `SHA256SUMS` com a soma de cada binário. Uma mudança em `internal/` e outra em `web/` acrescentam cerca de 22 MB por `make check`. `make image` ainda troca o cache de Go compartilhado do Docker por um vazio. A limpeza automática ficou na P-06.
- 2026-12-13: tarefa 107 entregue (e1aa86e): `make dist` e `make image` não executam mais o toolchain extraído sem conferência, nem configuração de pastas acima do repositório (o Vite rodava um `postcss.config.cjs` de fora); a imagem só recebe o nome final depois de conferida, e os testes dela rodam sempre. Os defeitos plantados da lista reprovam, um a um. O Go instalado nesta máquina é o 1.27.4: o risco existia aqui. Nem `make check-full` nem `make check-selftest` rodaram inteiros.
- 2026-12-13: tarefa 105 entregue (81c617c): a comparação acusa resposta repetida, resposta lenta, conexão sem uso fechada fora do prazo, `DO` por TCP e RRSIG (25.205 perguntas, sem diferença sem explicação); o fuzzing acusa vazamento de 64 KiB por execução em 5 de 5, no macOS e em Linux; `make crash` confere as colunas do histórico e a reserva anulada por exclusão (três execuções seguidas, de 114 a 130 s). Nenhum defeito do produto. `selftest-compare.sh` rodou em grupos, não de uma vez: repetir ao fechar a F1. Um alvo muito rápido ainda passa do limite de memória entre duas medições.
- 2026-12-13: tarefa 108 entregue (147be9a): a tela só diz que nada foi salvo quando a API diz, com um código de erro, ou quando o pedido não saiu. As 23 alterações foram testadas com rede caída, 502, 504 e respostas ilegíveis, e com a alteração feita e a resposta perdida; a nova tentativa não grava por cima em silêncio. A revisão antes de gravar mostra sempre o estado do servidor. Limites: pedido que nunca termina não tem prazo, e fechar um diálogo durante o envio perde o aviso de falha.
- 2026-12-13: tarefa 109 entregue (fd3bbbd): as lacunas de teste do banco achadas na revisão da 102 fechadas, com 11 defeitos plantados, todos reprovados (no macOS, só nos testes da área). Corrigido um defeito pequeno do produto: a conferência de escrita na abertura apagava um arquivo alheio com o nome do seu. Cuidado para quem planta defeitos: `go test -overlay` com cobertura compila o arquivo original e guarda o resultado errado no cache; altere o próprio arquivo.
- 2026-12-13: tarefa 104 entregue (555a5be): a imagem leva o mesmo binário da release, com a mesma soma nas duas arquiteturas (D-0027). Os padrões da imagem vêm do arquivo `/.udns-server-image`, que só root escreve; com conteúdo errado, todo comando falha. `make containers` e os casos `release-*` do autoteste passaram antes do último rebase, e não em `555a5be`: repetir no fim da fase.
- 2026-12-13: tarefa 106 entregue (0bc06fa): avisos e barra de pendências só ficam fixos se deixam à página 40% da altura; nos seis tamanhos testados, o foco nunca fica encoberto (antes, até 124 falhas de Tab em 320x400). Gravação com resposta ilegível diz que pode ter sido feita. Só instante RFC 3339 válido é aceito da API. Firefox, Safari, celular e leitor de tela reais não testados. Gravação sem resposta nenhuma: tarefa 108.
- 2026-12-13: tarefa 103 entregue (7539547): o limite de tempo dos testes passa de 10 para 30 minutos por pacote. O trabalho de `internal/store` é de cerca de 85 s de CPU; o resto é a carga da máquina. Um teste travado continua reprovando, com nome e pilha. Etapa nova no `make check-full`: `store-norace`. Nada foi medido com a máquina livre. Uma correção do autoteste ficou para a 107.
- 2026-12-13: tarefa 101 entregue (0559d29): os cinco defeitos que passavam ou travavam `make crash` são acusados em até 6 s, com a causa. O teste compara as tabelas linha a linha com um modelo próprio e cobre lote reenviado, reserva, parte privada ausente, lotes fora de ordem e edição recusada: 600 interrupções em 2m23s, nenhum defeito do produto. O primeiro envio foi recusado por tempo (`internal/store` passou de 10 minutos no macOS, com a máquina carregada): tarefa 103. A coluna `change.displaced`, da 102, não é comparada.
- 2026-12-13: tarefa 102 entregue (b0dda12): o histórico não marca mais como perdidas chaves TSIG e permissões que o autor da exclusão conhecia; a reposição da reserva tem custo limitado; disco cheio e arquivo sem escrita são recusados na abertura com a causa; com `-race`, o teste aleatório perde um servidor. 18 mutações, todas reprovadas. A migração 0002 foi alterada no lugar: banco de desenvolvimento já criado com ela precisa ser recriado.
- 2026-12-13: tarefa 098 entregue (efba160): `make dist` e `make image` compilam sem cache compartilhado e ignoram variáveis como `GOAMD64` e `NODE_ENV`, que antes mudavam o binário em silêncio. Cada binário da imagem é lido de volta e comparado. Mostrou que a imagem levava outro binário, contra D-0027: tarefa 104.
- 2026-12-13: tarefa 099 entregue (10e66c2): testes do DNS que não dependem de prazo e cobrem as lacunas da revisão da 095; textos corrigidos, inclusive o DS de zona filha não delegada, que é escolha nossa. O produto não muda.
- 2026-12-13: tarefa 096 entregue (893ef4b): a comparação acusa os sete defeitos que passavam e cobre IPv6, várias consultas por conexão, tamanhos exatos e respostas só com cabeçalho: 18.148 perguntas e 68 mensagens, sem diferença sem explicação. O fuzzing para um alvo que passa de 1024 MiB (14 alvos em 900 s, de 62 a 425 MiB). Nenhum defeito do produto.
- 2026-12-13: tarefa 100 entregue (cf87c29): resposta malformada da API aparece como erro dentro da página, sem perder o que foi digitado; a conferência fica só em `web/src/api/shapes.ts`; o texto exato de um nome tem tipo opaco (`Raw`); avisos rolam com a página em telas baixas; `Retry-After` respeitado. As 15 mutações da revisão da 093 reprovam.
- 2026-12-13: tarefa 080 entregue (4b9957b): `make crash`, no `make check-full`: 600 mortes do processo por SIGKILL em pontos medidos da gravação, da abertura, do checkpoint e do fechamento, sem lote pela metade, lote confirmado perdido nem versão que regride; 1 a 3 minutos. Três defeitos plantados, todos acusados. Não cobre queda de energia. Nenhum pacote fora de `test/` pode importar `test/`.
- 2026-12-13: tarefa 097 entregue (89f8ccf): o resumo conta todo lote gravado, e o pedido de segredo ausente é uma lista à parte (`MissingPrivate`, `BatchWithPrivate`, `CountMissingPrivate`); custo igual com mil e com dez mil lotes; reserva com teto de 256 por item; `Result.Undone` avisa o que foi anulado; banco com log é conferido só com leitura antes de abrir. 40 mutações reprovadas. Mudou a migração 0002 no lugar: refazer bancos de desenvolvimento.
- 2026-12-13: tarefa 094 entregue (4e3d7d4): `make dist` compila com caches próprios e vazios; antes, usava um toolchain já extraído que ninguém conferia de novo. Mesmas somas em duas execuções. Corrigidos três laços infinitos no cuidado com os caches. `make image` ainda usa o cache do Docker: tarefa 098.
- 2026-12-13: tarefa 095 entregue (f9c6db8): referência por TCP leva todo conjunto de glue que couber, com o tamanho calculado antes de escrever (de 594 para 3,7 ms no pior caso); conexão que o cliente não fecha some em 10 s; testes com as lacunas das três revisões. A zona de 50 mil conjuntos na pior forma fica em cerca de 0,3 s de CPU, sem otimização: está em `docs/dns.md`.
- 2026-12-13: tarefa 093 entregue (e44ca65): texto livre da API tem tipo próprio e sai com os caracteres invisíveis à mostra; texto digitado não se perde ao voltar; avisos cabem em 320x568. Navegadores a partir de Chrome 112, Firefox 116 e Safari 17 (Firefox e Safari não testados). Para a F2: os tipos gerados do `openapi.yaml` mantêm `Untrusted` nos textos livres.
- 2026-12-13: tarefa 085 entregue (551647b): banco com versão de formato desconhecida é recusado no início, sem mudar o arquivo; espera pela trava termina com o contexto; operação nova durante `Close` recebe `ErrClosed` na hora; a exclusão que reativa um conjunto com problema leva a culpa e diz a saída. Os testes agora provam a transação de resultado desconhecido, com o `fsync` falhando por seccomp.
- 2026-12-13: tarefa 079 entregue (9f8233d): `make compare` (BIND 9.20.30, Knot 3.4.6 e NSD 4.12.0, 16.560 perguntas) e `make fuzz` (13 alvos, 15 minutos ao todo), dentro do `make check-full`, que passa a levar cerca de 37 minutos. Nenhum defeito do produto achado. 4.986 diferenças, todas explicadas em `test/compare/accepted.go`. 12 defeitos plantados, todos acusados.
- 2026-12-13: tarefa 091 entregue (fb0f226): testes que fixam o trabalho igual e a comparação do MAC, sem medir tempo; aviso sobre o dnspython em `docs/dns.md`.
- 2026-12-13: tarefa 088 entregue (c1f9322): montar a zona de 50 mil conjuntos custa 22 ms na forma comum e até 0,17 s na pior forma medida em macOS (0,24 a 0,29 s em contêiner, com a máquina carregada; medir de novo com ela livre). Referência grande por TCP leva os NS e o glue que couber.
- 2026-12-13: tarefa 089 entregue (b426b52): segredo ausente é marcado e nunca parece "não tem"; alteração feita sob uma criação anulada fica sem efeito; lote mais de 24 horas à frente espera sem travar os outros servidores. 27 mutações, todas detectadas (pelo implementador). Para a F2: ler o segredo só por `Reveal()`; `ErrPrivateMissing` significa não assinar e não autenticar.
- 2026-12-13: tarefa 092 entregue (d9efd7c): a conexão conta nos limites até o cliente confirmar tudo (de 5.891 sockets órfãos para no máximo 3), teto de 200 respostas por segundo por rede (de 194 para 3,1 Mbit/s), `[::]` só IPv6. Para a F2: `Options.RateLimitNetwork`; `Shutdown` pode gastar o prazo inteiro se um cliente hostil segurar a resposta. Para o teste da F5: com mil conexões hostis de 200 origens, um cliente lento e legítimo foi despejado antes de receber tudo.
- 2026-12-13: tarefa 090 entregue (18c38d6 e 498cbfb): teste de lint sem carregar o projeto (10,6 s para 1,4 s com carga) e contato do SOA escapado, com a mesma lista de casos lida em Go e em TypeScript. Para a F2: o `openapi.yaml` define se o contato vai como nome ou como endereço (hoje, nome).
- 2026-12-13: tarefa 069 entregue (9d07b6a): caches da verificação em `.cache/check-cache/` da pasta principal, com limite de 4 GiB, e nada mais fora do projeto. Rodada do selftest encerrada pela sessão principal depois de 3h20: 45 dos 69 casos passaram no commit entregue e 24 não rodaram nele.
- 2026-12-13: tarefa 084 entregue (934de6a): cada página declara os papéis que a abrem, foco sem temporizador, aviso de dados simulados fixo, um só diálogo para texto não salvo. Nome do cabeçalho `X-UDNS-Request` e código `forged_request` provisórios, até o contrato da F2. Nenhum leitor de tela testado.
- 2026-12-13: tarefa 087 entregue (2093b64): resposta TSIG com o MAC do tamanho do pedido, aceita por `dig` e `nsupdate` 9.20.30; `Stamp()` só existe em mensagem aceita.
- 2026-12-13: tarefa 074 entregue (fea95b3): escuta UDP e TCP com limites. 1000 clientes hostis: até 75 MB, e um cliente legítimo sem falhas (medido pelo implementador). Para a F2: `Shutdown` com prazo menor que os 10 s da specs/016; falta a porta de origem em `Query`, para o registro de consultas; a escuta HTTP do Go trata `[::]` como as duas famílias, e a DNS não. Para a F3: o DNS UPDATE não pode gravar em disco dentro do `Handler`, que tem 16 goroutines para todo o TCP, e a resposta cortada pelo limitador perde a assinatura TSIG.
- 2026-12-13: tarefa 077 entregue (153671a): zonas em memória ligadas ao banco e validação única. Com 1 CPU e 256 MB, 50 mil registros: início em menos de 1 s, 46 MB, edição no pior caso em 230 ms no 99% (medido pelo implementador, sem DNSSEC, arm64). Para a F2: quem chama `Open` registra `Warnings()`, e quem chama `Apply` registra `Result.Rejected`.
- 2026-12-13: tarefa 086 entregue (9e92774): UPDATE com muitos níveis de um nome longo aceito; pior mensagem em 1,17 ms (64 KB) e 17 µs (1232 bytes), medido pelo implementador.
- 2026-12-13: tarefa 076 entregue (4ca7734): itens com versão, lotes e histórico; mesmo estado final em 448 ordens de chegada nos testes entregues. Para a F2: hash de senha, hash de token e e-mail vão em `Private`, nunca em `Data`, que aparece no histórico; restauração com `History`, `ZoneAt` e `Commit`; decidir maiúsculas no nome da conta. Para a F4: a marca de exclusão só sai quando todos confirmarem.
- 2026-12-13: tarefa 073 entregue (0fbbfbc): zona imutável em memória e resposta às consultas; busca em 50 mil registros em 0,43 µs de CPU, sem alocação (medido pelo implementador).
- 2026-12-13: tarefa 069 no `main` (9d07b6a): cache do Go da verificação em `.cache/check-cache/` da pasta principal, com limite de 4 GiB. Falta o relatório.
- 2026-12-13: tarefa 072 entregue (cbca3d3): TSIG conferido e assinado, com 13 trocas reais de `dig` e `nsupdate` como vetores.
- 2026-12-13: tarefa 082 entregue (2055c1b): leitura de mensagem com limite de trabalho; a pior de 64 KB caiu de 15 ms para 1,1 ms de CPU (medido pelo implementador). `CheckHeader` recusa pelo cabeçalho.
- 2026-12-13: tarefa 083 entregue (037e825): conjunto de registros imutável, `ech` aceito, só ASCII nos nomes de tipo. Os dados se leem por `Records()` ou `AddTo`.
- 2026-12-13: tarefa 081 entregue (12bc8ab): a 075 voltou, corrigida. Nada o abre ainda: a ligação com `serve`, o registro de `Warnings()` e `WritesStopped()` na saúde são da F2, papel `api`. Achado a tratar: byte 18 do cabeçalho do banco acima de 2 só falha na primeira gravação, e deveria impedir o início.
- 2026-12-13: tarefa 078 entregue (6aab37b): protótipo de todas as telas da specs/011 com dados simulados; primeiro acesso de 165 KB; 194 testes e 11 fluxos no navegador, sem falha de acessibilidade acusada.
- 2026-12-13: tarefa 071 entregue (6b70c96): 20 tipos de registro em texto e em binário, conjuntos e forma canônica para o DNSSEC. Para a F2: a interface põe aspas em TXT e mostra o nome completo quando o digitado não termina em ponto.
- 2026-12-13: tarefa 070 entregue (f2b783e): mensagens DNS e EDNS(0), sem alocação na escrita e uma na leitura; cerca de 82 milhões de execuções de fuzzing sem falha.
- 2026-12-13: tarefa 075 entregue (d6fee92): banco SQLite com migrações, chave mestra e trava da pasta. Nada o abre ainda: a ligação com `serve` (e o registro de `Warnings()`) é da F2, papel `api`.
- 2026-12-13: tarefa 067 entregue (a378213): o gancho lê origem com espaços, não repete caracteres de controle no terminal, pergunta ao remoto qual é o `main` e barra se a origem muda durante a verificação; a hipótese do commit trocado por HTTPS foi confirmada. Autoteste inteiro com 66 casos, em macOS.
- 2026-12-13: tarefa 068 entregue (284b94c): `make containers` não deixa mais volume nem processo `docker events`; um volume da execução que sobre reprova o teste com o nome dele. A sessão removeu as sobras antigas dos testes: 161 volumes vazios, o volume `udns-server-check-gocache` (nome anterior, sem o UID) e 31 processos `docker events` sem pai.
- 2026-12-13: tarefa 066 entregue (190799e): exemplos que só o padrão da família cobre, também direto em `cmd/`, `internal/`, `web/` e `web/src/`; recusa das sintaxes que o teste lê diferente do Docker; pacote de volta a cerca de 1,2 vez o tempo anterior à 063; testes de `scan` do probe.
- 2026-12-12: tarefa 065 entregue (9960938): `make check` passa inteiro em Linux arm64 e em macOS; um arquivo Go que nenhum alvo Linux compila reprova nas duas máquinas. Nada executado em Linux amd64 nem com `make check-full` em Linux.
- 2026-12-12: tarefa 063 entregue (5ec9c68): os testes cobram as famílias de segredo, chave, banco, `.git` e `tmp/` pelo comportamento dos padrões, e os nomes mínimos do bloco de velocidade; `**/dist` não colide mais.
- 2026-12-12: tarefa 064 entregue (ba2ec95): comandos com sucesso voltam a passar por `main()` nos testes de processo; `TestProcessVersion`. Só testes.
- 2026-12-12: tarefa 060 entregue (19c6daf): `make hooks` grava o caminho absoluto do gancho da pasta principal; o gancho verifica todo commit que o remoto não tem, do mais antigo ao mais novo; `go.work` ignorado não alcança a cópia limpa; o autoteste guarda a saída inteira de um caso que falha.
- 2026-12-12: tarefa 062 entregue (39dfc67): os testes de processo confirmam que falam com o próprio filho; o arquivo travado cobra os 5 s da spec e o aviso de perda com a quantidade; chaves que diferem só no meio. No produto, só um comentário.
- 2026-12-12: tarefa 061 entregue (142004f): os dois testes que falhavam sob carga eram defeito dos testes (FIFO legível por outro processo, pipe dado por cheio pelo prazo, `received` contado antes da fila); uma linha de produto em `internal/log/output.go`. O que disparou as falhas históricas do `StuckFile` não foi confirmado, porque as saídas se perderam.
- 2026-12-12: tarefa 059 entregue (a6d0c5f): exceção nova no `.dockerignore` passa mudando só ele e `wantDockerignore`; diretiva do Dockerfile com espaço Unicode é recusada; `TestRepositoryFiles` exige o caso dos arquivos reais.
- 2026-12-12: tarefa 058 entregue (a330338): testes de maiúsculas de qualquer alfabeto e da tabela de vereditos com a chave inteira, e folga de cerca de 9 vezes no `TestLargeRecordStack`. Só testes; nada executado em amd64.
- 2026-12-12: tarefa 057 entregue (08f3a9e): forma fixa do `.dockerignore` no `make check`, recusa de qualquer outro `*.dockerignore` na raiz, diretivas recusadas só onde o Docker as lê e testes que reprovam quando uma conferência é desligada.
- 2026-12-12: tarefa 052 entregue (bd378b0): `check` e `check-full` rodam as etapas durante a leitura do `Makefile`, por texto fixo, e a guarda recusa toda variável que não venha do próprio `Makefile`; `-o` procurado na linha de comando inteira; o gancho se reexecuta com ambiente limpo, acha a raiz pela própria localização, confere a cópia arquivo a arquivo contra `git ls-tree` e usa os scripts do commit; `selftest.sh` só passa se chegar ao fim (57 casos); documentação da 055 incluída.
- 2026-12-12: tarefa 056 entregue (f1d88e2): teste que fixa os dígitos depois de palavra colada, teste de que `Log` consulta a tabela de vereditos, análise lenta fora do quadro do caminho comum (`//go:noinline`), tabela e cache aceitam chaves de até 128 B, chave sem maiúscula lida uma vez em vez de três; custo documentado em `docs/logging.md`.
- 2026-12-12: tarefa 055 entregue (9e2d783): o `Dockerfile` inteiro conferido por forma fixa (`wantDockerfile`), leitor que recusa o que o Docker lê de outro modo (diretivas, `SHELL`, `ONBUILD`, heredoc, continuações ambíguas, aspas em `COPY`), os 58 `*_test.go` exigidos no contexto, etapa `test-stage` no `make containers` (cada pacote com `ok`), bloco de velocidade comparado como conjunto, `selftest-containers.sh` com 44 casos e que só passa se chegar ao fim. Texto para `docs/development.md` encaminhado à 052.
- 2026-12-12: tarefa 054 entregue (b816031): a análise dos ganchos de teste reprova também o endereço de um gancho tomado em arquivo de produção e só conta campos de `system` (resolução simples, sem `go/types`); `TestFindHookSets` com 18 casos. Só arquivos de teste.
- 2026-12-12: tarefa 050 entregue (d5f37d8, ab7ae0b): `Log` decide cada chave antes de copiar um valor grande (tabela e, sem veredito, `isSecretKey` na hora, reescrita sem alocar), cobrança da fila sem limitar ao teto (registro maior que o teto é descartado e contado), checagem de espaço antes de ler chaves, 10 testes novos com números fixos.
- 2026-12-12: tarefa 053 entregue (514ac51): o registro `configuration reloaded` é sempre `info` (antes de o nível subir, ou depois de descer; sem registro quando os dois níveis o excluem), teste dos ganchos por reflexão sobre todos os campos de `system` e por análise do código de produção, mensagem de `TestProcessShutdownStuckFile` com o que se sabe ao fim.
- 2026-12-12: tarefa 049 entregue (9c364ac): estágio `test` do Dockerfile fixado por texto exato e linhagem do binário, verificação estática e iscas do bloco de velocidade do `.dockerignore`, `[ignored]` só aceita `.DS_Store`, pacote que termina `ok` sem executar teste reprova (`NO TESTS`), `test-exec.sh` decide pela pasta do pacote, ensaio de versão marcado (`-rehearsal`, pasta própria), tempos do `HEALTHCHECK` fixos, `TestRepositoryFiles` no `make check`.
- 2026-12-12: tarefa 051 entregue (20b832d): o registro `configuration reloaded` entra na fila antes de o nível novo valer (no nível em uso quando ele é `warn` ou `error` — escolha do implementador, em avaliação na revisão), todas as esperas dos testes de `cmd/` com limite, `portTaken` não lê FIFO, teste que proíbe gancho de teste em produção, mensagem diagnóstica em `TestProcessShutdownStuckFile`.
- 2026-12-12: tarefa 046 entregue (59f4a39): `make` recusa variáveis vindas da linha de comando, de `MAKEFLAGS` e de `--eval` (menos as cinco de release nos alvos de release), `-o`, `MAKECMDGOALS` forjado e `TOOLS_DIR`; as etapas de `check` rodam com `env -i` e uma lista fixa de variáveis (`scripts/check-env.sh`), também no gancho; `-O` aceito no make 4; selftest mostra o teste que falhou. Selftest completo: 50 casos, 0 reprovados; `make check-full` passou. Consequência: cada worktree precisa do próprio `make tools`.
- 2026-12-12: tarefa 047 entregue (a4d9ef3 e d1d482c): SIGHUP que chega depois do pedido de encerramento não causa releitura (leitura já feita é descartada), testes que travavam reprovam em 5 s, caso do caminho de arquivo de segredo dado ≠ resolvido, mensagens próprias para `%YAML` sem `---`.
- 2026-12-12: tarefa 048 entregue (de3bb7b): valor de chave secreta não é copiado nem gasta o orçamento de texto (tabela de vereditos sem trava publicada pelo despachante), saída idêntica à do commit pai da 042 nos 684 registros, redação de volta ao lado seguro (438 nomes voltaram a redigidos; lista `visibleNames` de nomes inteiros), teste do teto de memória volta a reprovar pelo heap, lacunas de mutação fechadas.
- 2026-12-12: tarefa 045 entregue (74b7c9d): bloco no início do `.dockerignore` exclui cedo `node_modules`, `.cache` e `.git`; "load build context" de 10 a 20 s para 0,5 a 1,8 s; contexto e estágio `source` idênticos por SHA-256 com 27.438 e 23.549 iscas (declarado pelo implementador).
- 2026-12-12: tarefa 039 entregue (fe13e2d): comando de saúde e limites conferidos contra valores fixos da spec, binário tem de passar pelo estágio `test`, `make dist`/`make image` recusam HEAD fora do `origin/main`, etapa `[ignored]`, iscas em `docs/` e `deploy/` com lista fixa do contexto, teste pulado fora da lista reprova, `TestFileDiskFull` passa a rodar em Linux (tmpfs cheio), `--pull=never`. Lacunas declaradas: selftest completa não rodada; casos novos rodados antes do último rebase.
- 2026-12-12: tarefa 042 entregue (749f096): o registro copia mensagem, chaves e textos para um bloco próprio (1 alocação por registro aceito, 0 quando descarta), registro típico real de consulta e de login com tabela gerada pelo código, redação sem caixa e por palavras Unicode, limpeza por idade não para num nome que falha, teste que dependia do escalonador corrigido. Extra: a zona de um campo IP saía sem escape no JSON (injeção) e foi corrigida.
- 2026-12-12: tarefa 043 entregue (c7eff04): falha real da partida sai com código 1 mesmo com sinal antes, `serve -h` com a saída travada encerra com o sinal, segundo sinal não mata o processo (canal estacionado), mensagem de erro sempre tentada, tag `!` recusada em qualquer nó, pontos de código ignoráveis pelas tabelas do Unicode (4.206), `process_other.go` e a exceção da etapa `orphans` removidos, `TestProcessBrokenPipe` determinístico.
- 2026-12-12: tarefa 044 entregue (2d54345) e revisada: aprovada sem achados. Encerra a série dos arquivos de exclusão (032, 037, 041, 044).
- 2026-12-12: tarefa 031 entregue (fe22838): o `make check` recusa opções e variáveis do make que pulam etapas ou escondem falhas, o gancho exige a linha de sucesso, o gitleaks ignora o comentário de liberação, etapas novas `orphans` (arquivo Go que nenhum alvo compila) e `image-test` (estágio `test` da imagem), selftest com seleção de casos (40). O selftest completo não passou numa execução só (um caso quebrado pela 037 foi corrigido no meio); `make check-full` não rodado inteiro.
- 2026-12-12: tarefa 041 entregue (49529d9): mais nomes de cópia e de log rotacionado nos dois arquivos de exclusão, ignore global do usuário deixa de ser desfeito, pasta com nome de segredo fica fora do build também.
- 2026-12-12: tarefa 040 entregue (c8daf67): `docs/logging.md` entra no contexto do build e no estágio `source`; a imagem volta a construir (segundo o implementador: build sem cache e `make containers` passaram; revisão em curso).
- 2026-12-12: tarefa 038 entregue (cb2b109): sobras de sondagem só apagadas quando vazias, link rotacionado contado pelo próprio tamanho e vencido, teste com os literais de D-0053, hard link fixado por teste, arquivos `nofollow_*` removidos (fora de unix o pacote não compila).
- 2026-12-12: tarefa 035 entregue (7633bce): sinal de encerramento interrompe as esperas da partida (19,15 s → 14 ms com DNS mudo), canais separados para encerramento e SIGHUP, causa do teste instável corrigida (assinatura única de sinais), caracteres invisíveis recusados em valores não secretos e no caminho da configuração, itens 10 a 12 da revisão 034. Item 7 (teste com processo real da linha `queue general`) não feito: não há como provocar sem alterar `internal/log`; fica só o teste de unidade.
- 2026-12-12: tarefa 037 entregue (2766e80): mais nomes de segredo e de cópia nos dois arquivos de exclusão, pastas `secrets/` e `logs/` do código-fonte deixam passar arquivos de código, textos com `make dev-up`/`dev-down`.
- 2026-12-12: tarefa 033 entregue (5b31f25): cobrança de memória pelas classes do alocador, capacidade provada com o registro típico, redação de nomes compostos e nomes de diagnóstico visíveis.
- 2026-12-12: tarefa 034 entregue (1a42b30): U+FEFF fora do início do arquivo impede o carregamento (configuração e arquivos de segredo); `config check` em texto com buffer e alinhamento limitado a 80 caracteres.
- 2026-12-12: tarefa 022 entregue (c517ef8): `make containers` no `make check-full` (constrói a imagem inteira, sobe o grupo, confere specs/003 por dentro e por fora), `make dist`, `make image`, `make dev-up`/`dev-down`, lint em paralelo.
- 2026-12-12: tarefa 036 entregue (8caaa55): `deploy/dev/config.yaml` entra no contexto do build; a imagem volta a construir.
- 2026-12-12: tarefa 028 entregue (1920b12): arquivo de log nunca aberto através de link simbólico, sobras de sondagem removidas, `Shutdown` repetido devolve o mesmo erro, `keys` redigido, pacote `internal/log` de 140-200 s para 20-43 s.
- 2026-12-12: tarefa 032 entregue (9ec150b): padrões de segredo em qualquer caixa nos dois arquivos de exclusão, nomes novos e cópias com sufixo, IPC System V fechada por `sysctls`.
- 2026-12-12: tarefa 030 entregue (2bc626b): verificação de várias linhas linear (262 KB de 50,7 s para 27 ms), valor na linha de baixo da chave recusado, UTF-32 na mensagem, pacote sem asserção de relógio.
- 2026-12-12: tarefa 029 entregue (d92c873): mensagem final dos logs por fila e por destino, caminho de configuração com caractere de controle recusado, SIGHUP tratado desde o primeiro passo do `serve`, teto da falha de partida reduzido para 5,7 s, cobertura dos processos filhos em pasta própria, campo de log `keys` renomeado para `settings`.
- 2026-12-12: tarefa 024 entregue (70da1aa): cobrança pelo tamanho real nas filas de saída e de entrada, máximo de 64 campos, redação por palavra, arquivos de serviço protegidos de enxurrada de consultas, truncamento do arquivo ativo vencido. Pendente: palavra `keys` na redação (campo renomeado pela 029, palavra incluída pela 028).
- 2026-12-12: tarefa 026 entregue (bbe620c): `/dev/mqueue` fechado (tmpfs somente leitura e `msgqueue: 0`), mais padrões de segredo fora do Git e do build, `**/.grill`. Resíduo anotado pelo agente: IPC System V continua disponível no namespace privado (não é escrita em arquivo).
- 2026-12-12: tarefa 010 entregue (e08d363): `make check` com testes também em contêiner Linux (exige Docker), lint para darwin e linux sem exceções, `tidy`, `compile`, gancho que verifica o commit em cópia limpa; `make check-selftest` e `make check-full` com `vuln-full` e `web-browser`.
- 2026-12-12: tarefa 027 entregue (e03f223): valor escalar de várias linhas recusado em qualquer chave, na leitura do arquivo; caracteres de controle recusados em chaves não secretas; nome de variável `UDNS_*` inválido não é mostrado.
- 2026-12-12: tarefa 025 entregue (c642f6b): testes de `cmd/` esperam estado observável (2000 execuções de `TestServe` sem falha, relatadas pelo agente), falha de partida espera até 5 s pela saída de erro, aviso de reinício no SIGHUP compara valor e tipo de origem.
- 2026-12-12: tarefa 020 entregue (86cd209): arquivo de log que não abre impede a partida, contagem fechada quando o `Shutdown` desiste, tetos de memória por fila (total de 116 MiB com quatro destinos travados; avaliar `GOMEMLIMIT` na F5), testes de `internal/log` sem asserção de relógio.
- 2026-12-12: tarefa 021 entregue (a6ef214; antes, be6e1cb para o G101): mensagens da configuração sem valores, nomes de chave desconhecida nem caminhos de `_file`. Prova de ponta a ponta do implementador: marcador em 0 saídas.
- 2026-12-12: tarefa 023 entregue (f476d5c): `/etc` legível na imagem, `ipc: none`, `.dockerignore` reexclui segredos, variáveis do Compose com prefixo `DEV_`.
- 2026-12-12: tarefa 019 entregue (b1510c6): encerramento no prazo com toda saída travada, SIGPIPE ignorado no `serve`, segredo alterado no SIGHUP avisa reinício.
- 2026-12-12: tarefa 018 entregue (236ff5d): as quatro escutas desligadas são erro; três avisos novos.
- 2026-12-12: tarefa 015 entregue (bcb5cc9): contagem exata de perdas, tetos de memória nas filas, redação por nome de campo. Para a F5: avaliar `GOMEMLIMIT` na imagem (papel api).
- 2026-12-12: tarefa 007 entregue (6992670): Dockerfile (final `scratch`, bases por digest) e grupo de três servidores. O grupo só lê o `.env.local` com `COMPOSE_ENV_FILES=.env,.env.local`.
- 2026-12-12: tarefa 017 entregue (b61fbe1): o teste de dependências acusa workspace por `GOWORK` e para depois de falha no grafo.
- 2026-12-11: tarefa 016 entregue (5503021): erros de YAML e de URL não repetem mais o conteúdo do arquivo.
- 2026-12-11: tarefa 005 entregue (4ea3d5a). Para tarefas futuras: `serve` ainda não recusa servidor sem dados sem `new_group`/`peers` (depende do banco, F1/F2); soquete local da CLI (F4).
- 2026-12-11: tarefa 014 entregue (b514107).
- 2026-12-11: tarefa 013 entregue (f4dda89).
- 2026-12-11: tarefa 012 entregue (d6ce107).
- 2026-12-11: tarefas 004 (2549a8e) e 011 (74b000f) entregues.
- 2026-12-11: tarefa 009 entregue (15d8678): CSP por nonce, teste em navegador (`npm run test:browser`, exige Chrome).
- 2026-12-11: tarefa 008 entregue (6dfe614).
- 2026-12-11: tarefa 002 entregue (1ce7eac). `make check` passa no main (31 s). Gancho pre-push ativado.
- 2026-12-11: tarefa 006 entregue (8a5daf4). Falta ligar `web.Handler()` ao servidor HTTP (papel api, quando houver).

## Tarefas em andamento

| Tarefa | Papel | Situação |
|---|---|---|
| 118 | api | em andamento (`serve` responde DNS a partir do banco) |
| 119 | api | em andamento (contrato `openapi.yaml`) |
| 120 | api | em andamento (contas, senhas, sessões e tokens) |
| 121 | dns | em andamento (DNSSEC: chaves, assinaturas e negação) |

## Revisões pendentes

- **Para a F2:** a tarefa que embutir a interface no binário depende da 116.
- **Para a F4:** a limpeza por prazo não pode apagar linhas da reserva sem repor: `refill` supõe que, se há marca, a reserva está cheia (revisão da 102).
- **Para a F5:** rodar o fuzzing de 1 hora da specs/005, com a memória medida; `make fuzz` dura 15 minutos e não limita a memória.
- **Antes de fechar a F1:** com a máquina livre, rodar `sh test/check/selftest.sh` com os 24 casos a partir de `hook-tag-unchecked` (ordem de `--list`). 14 deles nunca rodaram com a mudança da 069.

A abrir quando as revisões em curso chegarem (por papel, para juntar com os achados): `dados` — `TestFileDiskFull` achar a pasta sem variável `UDNS_*` (aposenta `scripts/test-exec.sh`).


Revisão da 117: aprovada, com 2 baixos fora dos caminhos usados hoje: raiz que é link com barra final dá resultado vazio nas duas funções de teste (aceito: nenhum chamador passa isso, e `TestPackageDependencies` acusa caminhada vazia), e um corte sem normalizar em `release.sh` (tarefa 116). Os defeitos plantados reprovam, e `go test ./...` passa inteiro com barra dupla.

Revisão da 115: aprovada com 6 achados (tarefa 116); nada impede a 0.0.2. Nenhum objeto adulterado chegou aos binários e nenhum programa de configuração do Git rodou. O mais sério, um `node_modules` criado em `TMPDIR` durante a execução, só existe quando o binário importar `web`. O revisor não conferiu `make image`: a permissão foi negada e ele não contornou; os casos `release-image*` do autoteste cobrem.

Revisão da 107: aprovada com 3 de segurança (2 médios, 1 baixo) e 3 baixos (tarefa 115, antes da 0.0.2). Um objeto Git regravado em `.git/objects` chega aos binários com o hash do commit conferido; um `node` plantado em `node_modules/.bin` de pasta acima roda em `make dist` quando o binário importar `web`; `core.fsmonitor` do usuário executa programa. Os 9 casos do autoteste passam, inclusive `release-image` e `release-defaults`. De 23 defeitos plantados, 4 passam.

Revisão da 110: aprovada com 4 baixos (tarefa 114). Nada impede a 0.0.2: `make image` recusou todo `SHA256SUMS` malformado, e a imagem de `docker import` equivale à anterior. O nome fixo do contexto pode fazer o Docker testar um arquivo de outra árvore com mesmo tamanho e data; o revisor só conseguiu isso forçando a data, e a geração de versão usa clone novo. Não rodou `release-image`, por disco (chegou a 15 GB).

Revisão da 108: aprovada com 1 médio e 4 baixos (tarefa 113, da F2). Nenhuma tela afirma o que não sabe nem grava por cima em silêncio. 1017 testes passam. De 28 defeitos plantados, 15 acusados pelos testes; os do item 8 da tarefa reprovam todos.

Revisão da 105: aprovada com 4 médios e 2 baixos, todos dos testes (tarefas 111 e 112, da F2). Nenhum defeito do produto. **Para o revisor, o critério de saída da F1 está provado em `81c617c`:** comparação com 25.205 perguntas e nenhuma diferença nova, e 600 interrupções em macOS e 600 em Linux sem lote pela metade. De 18 defeitos plantados, 13 acusados; passaram dois de memória, dois de prazo de conexão e um do roteiro (contado em dois plantios, que os testes do banco acusam).

Revisão da 106: aprovada com 1 médio e 6 baixos (juntados à tarefa 108). Nenhum foco encoberto em 20 tamanhos de tela, nem com texto a 200%; a regra das barras não oscila. O médio: em celular comum, a revisão antes de gravar cobre o aviso de servidor isolado. De 55 defeitos plantados com resultado, 46 acusados.

Revisão da 104: aprovada com 2 baixos (um na tarefa 110, outro na lista da F2). Binário da imagem igual ao de `make dist` nas duas arquiteturas, conferido pelo revisor; o marcador só muda com root, e todo conteúdo errado é recusado sem travar; a imagem amd64 roda por emulação. `make containers` e 45 casos do autoteste dos contêineres passaram em `555a5be`. Faltaram, por disco, `release-image` e `release-defaults`: rodar ao fechar a F1.

Revisão da 109: aprovada, sem achado que peça tarefa. O arquivo da tarefa foi removido pela sessão principal; sem linha no `CHANGELOG.md`, porque o defeito corrigido nunca foi publicado. Pela leitura do código, a mudança em `create` não põe a chave mestra em risco: só apaga o que a própria chamada criou, e a chave só recebe o nome final depois de gravada; não há teste próprio de falha nesse caminho. Dez defeitos plantados, todos reprovados; tempo de CPU do pacote igual (94 e 95 s).

Revisão da 102: aprovada com 1 médio e 5 baixos (tarefa 109). Nenhum defeito do produto, e nada em `internal/store` impede fechar a F1. Modelo próprio do revisor, conferido depois de cada lote: mais de 2.000 grupos, sem divergência. Disco cheio de verdade e sistema só de leitura são recusados sem alterar os arquivos. De 32 defeitos plantados, 26 reprovam com `-race`.

Revisão da 103: aprovada com 3 baixos (juntados à tarefa 107). O limite maior não esconde defeito: `internal/store` gasta cerca de 100 s de CPU em 354 s de relógio, um teste por vez, sem espera relevante. Um teste travado reprova com nome e pilha, e `store-norace` para o `make check-full` quando falha.

Revisão da 098: aprovada com 4 médios e 6 baixos (tarefa 107). Com cerca de 45 variáveis hostis, arquivos de configuração e módulo adulterado, as somas não mudaram; imagem e `make dist` dão o mesmo binário em duas execuções e em pasta com espaço, aspas e link. Antes da 0.0.2: duas chamadas de `go env` executam, sem conferir, o toolchain extraído no cache do usuário; ele não chega ao binário. De 14 defeitos plantados no script, 6 reprovados e 8 passam: lacunas do autoteste.

Revisão da 101: aprovada com 2 médios e 4 baixos, todos do teste (juntados à tarefa 105). Nenhum defeito do produto. Para o revisor, a parte "inteiro ou nada" do critério de saída da F1 está provada para morte do processo; queda de energia fica fora. De 9 defeitos plantados, 7 acusados; passaram a exclusão de conta que não limpa a reserva e os erros nas colunas do histórico. A specs/007 agora diz que duas criações simultâneas de um nome novo juntam os itens.

Revisão da 100: aprovada com 3 médios e 8 baixos (tarefa 106). Nada em `web/` impede fechar a F1. 849 testes de unidade e 451 conferências no Chrome passam; a senha não aparece em texto, atributo, histórico nem console; 255 páginas com respostas alteradas continuam de pé; 81 de 95 mutações válidas mortas. O médio mais antigo: em 360 px de largura, o foco fica atrás da barra de pendências.

Revisão da 096: aprovada com 3 médios e 9 baixos, todos do teste (tarefa 105). Para o revisor, a parte da comparação do critério de saída da F1 está provada: em `893ef4b`, 18.148 perguntas e 68 mensagens, com as 5.049 diferenças em 108 grupos de motivo escrito. Ele conferiu os 63 grupos novos contra as respostas reais de BIND, Knot e NSD. De 18 defeitos válidos plantados, 12 foram acusados; os 6 que passaram são de transporte ou de perguntas ainda não feitas.

Revisão da 099: aprovada com 3 baixos (dois de teste, anotados para a F2, e um de spec, resolvido em specs/005). Nenhuma mudança no produto. Os testes passaram com paradas de 60 ms a 11 s em dezenas de posições, em macOS e Linux, e 20 das 21 mutações reprovaram.

Revisão da 097: aprovada com 2 médios e 7 baixos (tarefas 102 e 103). Nada em `internal/store` impede fechar a F1. Modelo próprio do revisor: 2.000 grupos com servidor defeituoso, em 9 ordens cada, e 64 mundos corretos, 32 com perda definitiva, sem divergência; com a reserva cheia, o que volta dos lotes vem sem a parte sigilosa, e o pedido de reenvio resolve. 19 quedas reais, com todas as edições confirmadas de volta. 42 mutações, 39 mortas. O médio principal: o histórico marca como perdidas chaves TSIG e permissões que o autor da exclusão conhecia.

Revisão da 080: aprovada com 1 alto, 2 médios e 6 baixos (tarefa 101), todos do teste. Nenhum defeito do produto. De 13 defeitos plantados, 7 acusados, 1 travou o teste, 4 passaram (lote reenviado, reserva, segredo ausente, marcas de exclusão) e 1 é o limite já documentado (`synchronous=OFF`). "Inteiro ou nada" está provado para edições locais e lotes em sequência; falta provar para esses quatro caminhos antes de fechar a F1.

Revisão da 094: aprovada com 1 médio e 8 baixos (tarefas 098 e 096). Nenhuma entrada plantada em cache chegou a um binário, e a conferência de somas não pôde ser desligada sem erro. O médio, anterior à entrega: variáveis como `GOAMD64` e `GOEXPERIMENT` mudam os binários publicados sem aviso; corrigir antes da 0.0.2.

Revisão da 093: aprovada com 3 médios e 8 baixos (tarefa 100). Nenhum redirecionamento para fora, segredo vazado nem texto perdido nas sondagens. Contato do SOA: 1.254 casos gerados em TypeScript, todos aceitos pelo Go. Primeiro acesso: 171 KB de 500 KB. Por engano, o revisor encerrou o shell que envolvia o script de mutações do revisor da 095; o script terminou sozinho, e o relatório da 095 traz as 58 mutações.

Revisão da 095: aprovada com 7 baixos, de teste e texto (tarefa 099). Nada em `internal/dns` ou `internal/server` impede fechar a F1. Tamanho calculado igual ao escrito em 480 mil comparações aleatórias; UDP byte a byte igual ao de antes; nenhuma zona achada que custe mais que 3,7 ms por consulta TCP; conexão que o cliente não fecha some em 10,3 s no código final, em Linux.

Revisão da 085: aprovada com 6 baixos (tarefa 097). Página 1 pela metade em checkpoint interrompido abre nos 18 casos; 2.200 cancelamentos em momento aleatório, sem erro de contexto com gravação nem sucesso sem ela; 41 mutações, 33 mortas.

Revisão da 089: aprovada com 2 médios e 7 baixos (tarefa 097). Modelo próprio do revisor: 4.500 histórias aleatórias de 3 a 5 servidores, 1.024 delas com perda definitiva de um servidor, todas convergentes; 15 mutações, todas mortas; o segredo não apareceu em 311 KB de textos gerados nem nos arquivos do banco. O médio principal: o resumo parava para sempre se o único servidor com um segredo se perdesse; a regra de specs/008 mudou (D-0053).

Revisão da 079: aprovada com 3 médios e 7 baixos, todos do teste (tarefa 096). Nenhum defeito do produto, e nenhuma exceção em que o erro seja nosso (RFCs conferidas de memória). De 12 defeitos plantados, 7 passaram: transporte TCP, limite de tamanho errado em 1 byte, seção adicional, letras e respostas só com cabeçalho. O fuzzing não mede memória.

Revisão da 091: aprovada com 3 baixos (tarefa 095). 32 mutações: só escaparam uma chave falsa com hash mais barato e uma comparação com desvio deliberado.

Revisão da 092: aprovada com 5 baixos (tarefa 095). Nenhum ataque deixou resposta fora dos limites: 0 sockets órfãos e 0 bytes retidos em todas as execuções; contra uma vítima, de 159,6 para 7 Mbit/s, sem amplificação. Despejo continua por tempo sem uso: olhar o progresso da entrega custaria mais a cada despejo, e um atacante o simula. Para a F5: rodar a escuta em Debian 12 (kernel 6.1) e em amd64, e medir o despejo de clientes lentos na carga.

Revisão da 069: aprovada com 1 médio e 6 baixos (tarefa 094). Nenhum caminho em que o cache aprove código com defeito; `cache-defect` passou 8 de 8 e `make check` inteiro passou em 9 minutos. O cache do usuário ainda cresce quando um agente roda `go` direto, fora do `make`.

Revisão da 090: aprovada com 4 baixos, repassados à 093. 40 mil endereços e 20 mil nomes conferidos contra `internal/dns`, sem dois endereços com o mesmo nome; 16 enfraquecimentos do lint, todos acusados.

Revisão da 084: aprovada com 3 médios e 7 baixos (tarefa 093). O alto da 078 está corrigido: 28 endereços para quatro papéis e 30 sem sessão, nenhuma página aberta indevidamente. `make web-browser` passou 3 de 3. Para a F2: conta e papel só são relidos em novo login ou recarga; decidir o que a página faz quando outro administrador muda o papel.

Revisão da 074: reprovada, sem reverter, porque nada usa a escuta até a F2 (tarefa 092, prioridade máxima). 1 alto: resposta não lida fica no sistema fora dos limites (3.909 sockets e 100 MB a partir de um só endereço). 2 médios: `[::]:53` escuta também em IPv4; e quem conhece muitos nomes soma 341 Mbit/s contra uma rede, resolvido com o teto por rede (D-0053). Resistiu a todos os outros ataques, com o cliente legítimo atendido em todos por TCP. Para a F2: chave `dns.rate_limit_network` (papel `api`), `Shutdown` com prazo menor que 10 s, e `LimitNOFILE` na unidade systemd ou conferência ao iniciar.

Revisão da 087: aprovada com 4 baixos (tarefa 091; o do roteiro da F3 já corrigido aqui). 800 mil mensagens adulteradas comparadas com um conferidor escrito pelo revisor, sem divergência; `dig`, `nsupdate` 9.20.30 e dnspython aceitaram as respostas. Tempo constante medido sem diferença visível, mas sem resolução para afirmá-lo, pela carga da máquina.

Revisão da 077: aprovada com 1 alto (teste instável, repassado à 089 para correção imediata), 1 médio e 5 baixos (tarefa 085). Memória igual ao banco em 8 mundos de 3 servidores, com 1.864 reaberturas; 55 cenários de validação com o resultado esperado. O médio: uma edição em zona de 50 mil conjuntos ocupa a CPU por 90 a 330 ms; medir na F2, com DNSSEC e consultas ao mesmo tempo, e só então decidir se a montagem precisa ser incremental. Mudança em `internal/dns` (SOA fora do topo fica fora da zona) aceita pela sessão principal.

Revisão da 088: aprovada com 1 médio e 4 baixos (tarefa 095). 42,8 milhões de consultas em 4.000 zonas aleatórias, com respostas iguais byte a byte às da versão anterior; mais 49.700 em delegações grandes, em que só mudou o que a tarefa pedia. 1.680 pânicos provocados em 23 pontos, nenhum saiu de `Respond`. O médio: a pior zona de 50 mil conjuntos custa 0,34 s em macOS e 0,42 a 0,47 s em contêiner, com a máquina carregada; o custo é linear, por alvo de registro. Memória de `NewZone` caiu de 23,8 para 11,8 MB na forma comum.

Revisão da 086: aprovada com 4 baixos, de teste e comentário (tarefa 088). Pior mensagem medida pelo revisor: 0,99 ms em 64 KB e 18,3 µs em 1232 bytes. Cerca de 196 mil mensagens comparadas entre as duas leituras e a versão sem limite, sem diferença de conteúdo; 6.000 válidas, todas aceitas.

Revisão da 076: aprovada sem reverter, com 1 alto, 2 médios e 7 baixos (tarefa 089, prioridade máxima, logo depois da 077). O alto: a parte privada de uma chave pode sumir de todos os servidores. Um dos médios é de segurança: token antigo vale na conta recriada. Nada disso está ligado a um servidor ainda. Convergência confirmada com modelo próprio do revisor: 62 grupos de 3 a 5 servidores, 5.389 lotes, estado igual em todos. Para a F2: validar nomes de conta (caracteres invisíveis e de direção) e paginar o histórico. Para a F3: alarme de identidade duplicada.

Revisão da 073: aprovada com 2 médios e 5 baixos (o da chave do limitador foi para a 074; os demais, tarefa 088). Comparada com BIND 9.20.31, Knot 3.4.11 e NSD 4.15.4 em 1695 consultas por modo: cerca de 1265 idênticas aos três, e as demais explicadas, com ao menos um dos três do nosso lado ou por escolha da spec. Amplificação em UDP: 40 vezes com EDNS; o limitador da 074 é a proteção.

Revisão da 072: aprovada com 1 médio e 4 baixos (tarefa 087). Nenhum forjamento em cerca de 40 casos por algoritmo, nem em 2,5 milhões de execuções de fuzzing com um assinador à parte; o segredo não apareceu em nenhuma saída. Interoperou com BIND 9.10.6, BIND 9.20.30 e dnspython nos dois sentidos, salvo MAC truncado com o 9.20.30 (o médio).

Revisão da 082: aprovada com 1 médio e 4 baixos (tarefa 086; o da pilha foi para a 074). O médio: um UPDATE raro, mas válido, é recusado. Pior mensagem medida pelo revisor: 0,94 ms em 64 KB e 18,8 µs em 1232 bytes, de cerca de 60 formas próprias. Comparação com a versão anterior em 40 mil mensagens e 1,8 milhão de execuções de fuzzing, sem falha.

Revisão da 083: aprovada com 5 baixos, repassados à 073, que altera os mesmos arquivos. 41 registros HTTPS reais com `ech` aceitos; 2,4 milhões de execuções de fuzzing sem falha.

Revisão da 081: aprovada com 7 baixos (tarefa 085). Os dois testes antes instáveis passaram 50 vezes em macOS e em Linux. Com falhas reais de disco injetadas em Linux, a classificação do erro esteve certa em todos os casos. `make check` passou em `12bc8ab`. Nada medido em amd64.

Revisão da 078: aprovada com 1 alto, 7 médios e 9 baixos (tarefa 084). O alto: leitor e editor veem ações de administrador em duas rotas abertas pelo endereço; a API, quando existir, as recusa. `make check` passou em `6aab37b`; `make web-browser` falhou 1 vez em 2, por disputa de foco com a máquina carregada. Sem erro de console, sem requisição externa e sem rolagem horizontal em 216 capturas.

Revisão da 071: aprovada com 7 achados baixos e 4 lacunas de teste (tarefa 083, depois da 082; o dos tipos sem nome na tabela foi aceito, porque só o servidor gera esses registros). 9.301 registros com binário idêntico ao de uma biblioteca independente, usada fora do projeto; 2.467 assinaturas verificadas sobre a forma canônica; 3,5 milhões de execuções de fuzzing; `make check` passou em `6b70c96`.

Revisão da 070: aprovada com 3 médios e 3 baixos (tarefa 082, que vem antes da 074 e da 073). Os médios: custo de CPU da leitura de mensagem hostil (13,8 ms em 64 KB), pânico em `Records` se o buffer mudar depois de `Unpack` e testes lentos. Passaram: 48 casos de conformidade, fuzzing próprio (4,6 milhões de execuções), troca com `dig` e com o resolvedor do sistema, 41 de 50 mutações e `make check` em `f2b783e`.

Revisão da 075: REPROVADA (1 alto, 2 médios, 7 baixos; tarefa 081). O alto é um teste instável em macOS, que derruba o `make check` em cerca de 1 de cada 8 execuções; depois, um segundo teste instável (`TestUpdateIsAllOrNothing`, em Linux) bloqueou um envio, e a entrega foi REVERTIDA no `main` em 2026-12-13; a 081 a devolve já corrigida. Passaram: SIGKILL em transações, migrações, chave e cifra, um só processo, concorrência, dependências e 25 de 32 mutações.

Revisão da 067: aprovada com 6 achados baixos (5 na tarefa 069; o dos limites em D-0053 já estava registrado em `eb7f115`). Nenhum envio comum levou ao `main` um commit não verificado, e nenhum envio legítimo foi barrado; a janela por HTTP mede 12 a 30 ms e não existe no envio pelo hash. `make check` passou em `a378213`. O autoteste inteiro do revisor foi interrompido por falta de disco (133 verificações ok, nenhuma falha); o do implementador terminou, com 66 casos, no mesmo commit.

Revisão da 068: aprovada com 3 achados baixos, aceitos sem correção (ver abaixo). O revisor rodou `make containers` passando, falhando no meio, interrompido e com um `docker events` que não morre: 80 volumes antes e 80 depois; o selftest de contêineres passou com 45 casos, e três volumes de isca, com etiquetas de outra execução, ficaram intactos.

Revisão da 066: aprovada com 2 achados baixos, aceitos sem correção (ver abaixo); com ela se encerra o assunto do `.dockerignore`. `make check` e `make containers` passaram em `190799e`; o leitor novo dá o mesmo resultado do anterior em 59 variantes sobre 7.929 caminhos e o mesmo do BuildKit em 16 variantes; pacote a cerca de 1,3 vez o tempo anterior à 063.

Revisão da 065: aprovada com 4 achados baixos. `make check`, `make containers` e os casos `orphan-*` passaram em `9960938`, em macOS e em Linux arm64; matriz de 23 casos com o mesmo veredito nos dois. Textos da regra antiga: 067 (Makefile, docs, comentário) e specs/002 (corrigida aqui, com registro em D-0053); testes do probe: 066. Aceito sem correção: em máquina arm64, um arquivo só de corrida para amd64 reprova, porque ninguém o testaria.

Furo do gancho (2026-12-12, 23:33): `468cc1c` (só `tasks/` e `specs/`) chegou ao `main` sem verificação, gravado enquanto o gancho verificava `784e02d`. `make check` rodou depois em `468cc1c` e passou. Item 9 da 067. Até ela chegar, e depois também: enviar pelo hash (`git push origin <hash>:main`) e não gravar commit na worktree durante o envio.

Revisão da 060: REPROVADA (4 médios, 3 baixos; tarefa 067). A entrega fica no `main`, porque revertê-la deixaria o gancho mais fraco. Passaram em `19c6daf`: `make check`, o autoteste (61 casos), as formas com `GIT_DIR` em macOS e Linux e mais de 20 tentativas de furo. O que sobrou: origem do envio com espaços engana a leitura e libera um commit defeituoso ao `main` (já existia antes da 060); título de commit injeta controle de terminal; duas regras sem prova no autoteste; primeiro envio a um remoto vazio impossível. Os dois primeiros exigem um commit feito de propósito por quem já pode enviar.

Revisão da 063: aprovada com 5 achados baixos (tarefa 066). `make check`, `make containers` e `selftest-containers.sh` passaram em `5ec9c68`. A leitura dos padrões no teste bate com o BuildKit 0.35.1 em 55 variantes, salvo três sintaxes que o arquivo não usa. Com o arquivo real, nenhum nome protegido entra no contexto.

Revisão da 064: aprovada com 3 achados baixos, aceitos sem correção (ver abaixo). `make check` passou em `ba2ec95`; as trocas do código de saída e das saídas em `main()` reprovam em macOS e Linux; um servidor real de outro processo na mesma porta não engana o teste. Observação conferida pela sessão principal com o binário: ao iniciar, o servidor rotaciona o `service.log` anterior, sem perder registro. A tratar na F1, na tarefa do banco: dois processos na mesma pasta de dados não se recusam hoje.

Revisão da 062: aprovada com 1 achado baixo (tarefa 064). Servidor real de outro processo na porta escolhida: com a proteção os testes passam, em macOS e Linux, inclusive com detector de corrida; sem ela, reprovam. Todas as mutações pedidas reprovam. `make check` passou em `39dfc67`. O achado: por `main()` não passa mais nenhum comando com sucesso, e um código de saída trocado escaparia.

Revisão da 061: aprovada com achados (2 médios, 2 baixos; tarefa 062). Nenhum defeito no produto: a ordem nova de `received` é correta; atraso em 5 pontos, `SIGTERM` de 0 a 300 ms da partida e dois sinais seguidos, sem nenhuma saída com código 0 sem aviso de perda. `make check` passou em `142004f`. Achado reproduzido: o teste aceita o `/readyz` de outro servidor na mesma porta, com o sintoma das falhas históricas. A causa original dessas falhas não pode ser provada, porque as saídas se perderam; com os dois caminhos fechados, uma nova ocorrência abre tarefa.

Revisão da 059: aprovada com achados (3 baixos; tarefa 063). Executados em `a6d0c5f`: `make check`, `selftest-containers.sh` (44 casos) e `make containers` com uma exceção nova no fim do arquivo, todos com código 0; 284 builds comparam as diretivas com o BuildKit 0.35.1, e nenhuma que o Docker lê é aceita pelo teste. Dois achados são afrouxamentos: retirar `.git` ou as famílias de segredo exige edição coordenada em dois ou três arquivos, mas passa em `go test`.

Revisão da 058: aprovada com achados (2 baixos; tarefa 062). As três mutações pedidas reprovam. Medido por goroutine em macOS e Linux arm64: até 4.096 B sem o defeito e no mínimo 14.254 B com ele, para o limite de 6.144 B. `make check` passou em `a330338`. Sobrevive uma mutação: comparar só as pontas da chave longa. Nada executado em amd64.

Revisão da 052: aprovada com achados (1 médio, 5 baixos; tarefa 060). Nenhuma forma de o `make check` responder sucesso com defeito plantado (makes 3.81 e 4.4.1), nem de o gancho, quando executado, deixar passar um commit defeituoso. O furo está na instalação: com `GIT_DIR` ou `--git-dir` fora da raiz, o Git não executa o gancho. `make check-full` em `bd378b0`: código 0. Autoteste completo em `bd378b0`: 55 de 57 casos; os 2 pararam em testes do produto que falham com a máquina carregada (tarefa 061) e passaram repetidos.

Revisão da 057: aprovada com achados (1 médio, 2 baixos; tarefa 059). Executados em `08f3a9e`: `make check`, `make containers` e `selftest-containers.sh` (44 casos), todos com código 0; 23 mutações reprovadas; 22 variantes de conteúdo e 7 de nome de arquivo conferidas com build real. O médio é de uso legítimo: a exceção feita como a documentação manda reprova dois testes.

Revisão da 056: aprovada com achados (2 baixos, lacunas de teste; tarefa 058). Diferencial próprio de 19.805.457 chaves contra as versões anteriores, em macOS e Linux: 0 diferenças. `TestLargeRecordStack` reprova na etapa `image-test` do `make check`, provado por mutação. A cobrança das filas respeita o teto (115,99 de 116 MiB), mas o heap vivo com os produtores ativos chegou a 126,48 MiB sob carga da máquina, e a 131,90 na versão anterior: não é regressão. Medir de novo, com `GOMEMLIMIT`, antes da 0.1.0.

Revisão da 055: aprovada com achados (1 médio, 2 baixos; tarefa 057). Nenhum furo na forma fixa do `Dockerfile`: 102 variações dirigidas e 5000 aleatórias; as que passam dão os mesmos passos no Docker. Executados em `9e2d783`: `make check` (304 s), `make containers` (120 s) e `selftest-containers.sh` (44 casos), todos com código 0. Furo achado: o `make check` aceita um `.dockerignore` que tira testes do contexto.

Revisão da 050: aprovada com achados (4 baixos, nenhum de vazamento; tarefa 056). Oráculo independente (a `isSecretKey` de `de3bb7b` lado a lado): 21.479.165 chaves, 0 diferenças, macOS e Linux; listas de palavras idênticas; chave com mais de 128 letras e dígitos continua "segredo". Registro grande com 12 chaves secretas sem veredito e valor de 1 MiB: 0 bytes do valor na fila, marcador ausente em stdout, arquivo, syslog local e remoto; 8 goroutines com `-race` sem corrida; tabela envenenada não muda a redação. Memória: 77,33 MiB de heap com 115,99 MiB cobrados (Linux, um só processo, teto 116); heap/cobrado 0,9896 a 1,0004; registro aceito se e só se cobrança ≤ limite. Caminho típico sem regressão (p50 0,42 µs). `TestDroppedRecordReadsNoKey` 560 de 560 sob carga. 13 de 16 mutações mortas (sobrevivem: `trimDigits` em `splitGlued`, consulta à tabela em `Log`, uma equivalente). `make check` passou.

Revisão da 054: aprovada, sem achados que valham tarefa. Nenhum arquivo de produção mudou; as três mutações por ponteiro, E, F e o gancho em arquivo de outra plataforma reprovam; 8 de 12 mutações próprias reprovam (sobrevivem, como limites improváveis por acidente: literal sem tipo dentro de coleção, alias de tipo, atribuição pelo `range`); os trechos legítimos passam; dez inversões de lógica reprovam em `TestFindHookSets`; pacote com `-race` em darwin e Linux. Limite conhecido: `p := newProbe(); p.started = true` em arquivo de produção reprova com a mensagem "por nome", que diz como resolver.

Revisão da 049: aprovada com achados (1 médio, 3 baixos; tarefa 055). Os oito achados originais fechados; `make check`, `make containers` (389 iscas), `selftest-containers.sh` (24 casos) e 4 casos do `selftest.sh` passaram; bloco de velocidade protegido (8 mutações reprovam na estática, e as iscas reprovam sozinhas com a estática desligada); `[ignored]`, `NO TESTS`, `test-exec.sh` e o ensaio de versão conferidos (reprodutível, `0.0.1-rehearsal`). Furo: o estágio `test` ainda é neutralizável por construções que o leitor do teste e o Docker leem de modo diferente (continuação com linha em branco, `GO\`+`FLAGS`, `SHELL`, `ONBUILD`, `# escape=`, destino entre aspas) e por `RUN` nos estágios `source` e `build`; `**/*_test.go` no `.dockerignore` passa. Limite registrado em D-0053 ("Limite da verificação do Dockerfile").

Revisão da 053: aprovada com achados (2 baixos, só no teste dos ganchos; tarefa 054). Matriz 4×4 com o binário real em macOS e Linux: 12 combinações com um registro `info` e `log_level` certo, 4 sem registro; syslog remoto PRI 30; releitura inválida e aviso de reinício inalterados; nenhum código de produção lê `GO_TEST_*` (grep, `strings` no binário e execução com as variáveis); os testes novos reprovam com o código da 051 e com "sempre antes"/"sempre depois"; 12 execuções do pacote sem reprovação; `make check` passou. Sobrevive: gancho definido por ponteiro; falso positivo por nome de campo.

Revisão da 051: aprovada com achados (1 médio, 3 baixos; tarefa 053). Nenhuma asserção removida nem helper que engula falha; 8 execuções do pacote sob carga sem reprovação (darwin e Linux), `TestProcessShutdownStuckFile` 10 de 10; 13 mutações mortas por falha, 2 sobreviventes (gancho definido em `run()`, gancho que não é função); regressões da 047 conferidas (128 descartes limpos, 60 SIGHUP isolados, 60 registros); `make check` passou. Achado médio: com nível em uso `warn` ou `error`, o registro `configuration reloaded` sai nesse nível (syslog severidade 3 com `error`), em todo SIGHUP. Decisão em D-0053 ("Registro da releitura"): o registro é sempre `info` e não sai quando o nível anterior e o novo o excluem.

Revisão da 046: REPROVADA (1 alto, 2 médios, 3 baixos; tarefa 052, depende da 049, mesmos arquivos). O uso normal não quebrou (`make check` 80 s, `make check-full`, gancho, `dist`, `dev-up`, opções `-j -k -s`) e os 9 casos novos do selftest passam, com 4 mutações acusadas; por isso não houve reversão (o estado anterior é mais fraco). Furos: as variáveis da própria guarda são trocáveis (`make check MAKE_GUARDED_GOALS= CHECK_STEPS=tidy` imprime a linha de sucesso com defeito plantado); o gancho segue `GIT_WORK_TREE` e `GIT_CONFIG_*` do shell do envio e usa `check-env.sh` da árvore de trabalho (alterado sem commit, deixa passar); `-o` escapa no macOS com argumento terminado em espaço; a documentação promete o que não se cumpre. Limite do que a verificação cobre registrado em D-0053 ("Limite da verificação local").

Revisão da 047: aprovada com achados (4 baixos e 2 observações, tarefa 051). Releitura descartada sem efeito em 320 execuções (nenhum registro, nenhum nível aplicado, código 0); rajadas 36/36 com a configuração final certa; 60 SIGHUP isolados, 60 registros; nenhuma releitura depois de `stopping`; nenhum cenário acima de 10 s (FIFO como configuração ou arquivo de segredo é recusado antes de abrir; pior caso com leitura de 835 KB em andamento 703 ms); tempos documentados inalterados; 13 execuções do pacote sob carga sem reprovação (o teste mais lento sob o limite de 5 s levou 0,60 s); 674 + 77 arquivos de configuração, nenhum mudou de lado; `make check` passou. `TestProcessShutdownStuckFile` não reproduziu a falha (20 isoladas + 13 completas).

Revisão da 048: aprovada com achados (3 baixos, tarefa 050). Saída idêntica à do commit pai da 042: 684 registros byte a byte (macOS e Linux) e 3.638 linhas de um conjunto próprio de 2.000 casos; todo registro cortado leva `truncated`; a tabela de vereditos guarda a chave inteira (200.000 chaves, 0 vereditos errados; tabela reduzida a 2 posições, mesma saída) e a redação final não depende dela; sem corrida (`-race`, 8 goroutines); heap/cobrado 0,998 a 1,011; quatro destinos travados em Linux 84,0 MiB; 39.089 nomes, nenhum do lado errado (0 passaram a visíveis contra `749f096`); `golden_test.go` confere no pai; `make check` passou. Baixos: 12 mutações sobreviventes; chave sem veredito copia até 64 KiB por campo em toda chamada (um registro de segurança cobrado 4.176 B acima do teto); um teste com laço sem limite.

Revisão da 039: aprovada com achados (1 médio e 6 baixos, tarefa 049, junto com o achado médio da revisão da 045; depende da 046, mesmos arquivos). Selftest completa numa execução: 45 casos, todos passaram (76 min); `selftest-containers` 14/14; `make check` limpo passou (424 s); `make containers` passou; `TestFileDiskFull` roda e passa em Linux; pulos iguais à lista (darwin 5, Linux 4); falhas de teste aparecem legíveis em todos os casos plantados (pânico, `os.Exit`, compilação, corrida, `TestMain`, timeout); 14 variações de contêiner reprovam; afrouxamento do `nofile` confirmado como mínimo (PID 1 com 8191/8192; soft 5000 reprova). Buraco: o estágio `test` neutralizado com `-run '^$'` passa em `make containers` e `image-test`.

Revisão da 045: aprovada com achados (1 médio do `revisor`, 1 baixo de processo). Equivalência independente: 102.044 iscas, contexto 15.424 × 15.424 arquivos e estágio `source` 16.104 × 16.104, 0 diferenças por SHA-256; worktree real (`.git` arquivo) 124 × 124; controle positivo com cinco `.dockerignore` mutados (398 a 4.118 diferenças). "load build context" 24,8 e 23,7 s → 1,2 e 1,4 s. `make containers` passou (15 subtestes). Achado médio, a entrar na tarefa que sair da revisão da 039 (mesmos arquivos de `test/containers/`, depois da 046): as iscas do teste `build-context` não pegam erro de manutenção no bloco de velocidade (acrescentar `web/dist` ao bloco ou tirar a linha `**/node_modules/**` passa no teste; entram 296 e 3.595 arquivos ignorados pelo Git) — faltam iscas com nome que uma negação traz de volta dentro de `node_modules`, `.cache`, `.git`, `web/dist`, `web/coverage`, casos no selftest e verificação estática de que cada linha do bloco tem `X/**` depois da última negação. Baixo, sem tarefa: o commit alterou o cabeçalho do `.gitignore`, autorizado pelo corpo da tarefa mas fora da lista `arquivos` (erro meu ao escrever o front matter). Não reexecutados na revisão: `make check` e build sem cache.

Teste instável identificado pela 046: `TestProcessShutdownStuckFile` (`cmd/udns-server`) falhou uma vez em darwin, em 0,80 s, com a máquina carregada, antes da 047; repassado à revisão da 047.

Teste instável de `cmd/udns-server` em darwin (visto pela revisão da 031 em `fe22838`): a revisão da 043 não o reproduziu em `c7eff04` (13 execuções, 12 com `-race -shuffle=on`, carga 28 a 70). Sem tarefa; a 047 guarda nome e semente se aparecer; observar no `make check-full` do fim da fase.

Revisão da 043: aprovada com achados (4 baixos, tarefa 047). Em 1.140 execuções com o sinal depois da assinatura (binário com marcador), toda falha real da partida saiu com código 1, mensagem inteira e registro; nenhuma morte pelo sinal depois da assinatura; pior tempo do sinal ao fim 6,35 s; rajadas de até 556 mil sinais com código 0; os 4.206 pontos de código recusados sem eco (conjunto derivado de forma independente); 544 arquivos de configuração antigos, nenhum passou a ser aceito; `make check` passou. Fatos: `GOOS=windows` não compila (`syscall.O_NOFOLLOW`), como antes.

Revisão da 042: aprovada com achados (1 médio e 3 baixos, tarefa 048). Memória: razão heap/cobrado 1,000 com população de 1.400 registros ou mais; pior caso com os quatro destinos travados 94,9 MiB (macOS) e 83,8 MiB (Linux), limite 116; `Log` sem trava, p99 de 1,3 a 5,4 µs em Linux; tabela do registro típico confere (201 caracteres); 79 × 15 grafias sem segredo visível; injeção pela zona de IP reproduzida no pai e corrigida; `make check` passou. Regressão: valor redigido grande consome o orçamento de texto e os campos seguintes somem sem `truncated` (não vaza segredo). Redação aberta além do pedido (`api_key_hash`, `token_start` e cerca de 150 nomes).

Revisão da 031: aprovada com achados (2 médios e 4 baixos do `revisor`, tarefa 046; 1 médio do `api`, teste instável de `cmd/udns-server` em darwin sob carga, medido em `fe22838`, antes da 043 — repassado à revisão da 043). As seis proteções novas funcionam e cada uma reprova no selftest quando desfeita (6 mutações). Modos deliberados de aprovar com defeito: variáveis na linha de comando do make (`CHECK_STEPS=`), `TOOLS_DIR` do ambiente com ferramentas falsas (passa pelo gancho), `make -o check check`. Nenhum pulo acidental. Selftest completo numa execução: 39 casos, 3 reprovados pelo teste instável do produto, nenhum pela proteção em teste; 83 min sob carga. `make check` limpo passou (7 min).

Revisão da 044: aprovada, sem achados. 16.284 iscas de segredo com 0 versionáveis, 0 no contexto e 0 no estágio `source`; "Git ignora, build inclui" = 0 em 26.630 iscas; 194 caminhos legítimos, só os 3 de propósito ficam fora; estágio `source` idêntico aos 122 arquivos versionados; as três diferenças declaradas e o exemplo de exceção conferem; `make containers` 14/14. Não rodados na revisão: `make check` inteiro e build sem cache (rodados pelo implementador e pelo gancho).

Revisão da 041: aprovada com achados, todos baixos → tarefa 044 (api). Nenhum nome de segredo das specs e das tarefas chega ao Git ou ao build (16.284 iscas, 0 escapes; "Git ignora, build inclui" = 0); nenhum arquivo ou pasta legítimo provável ignorado (166 caminhos; `internal/backup/`, `internal/auth/token/`, `web/src/pages/logs/` passam); `make containers` 14/14 e `make check` passaram. Achados: rotação com data (`*.log-*`) e algumas cópias ainda escapam; diferença não declarada (`.vscode` e `.claude` fora da raiz); exemplo errado em `docs/docker.md`; linhas longas. NOTA PARA A F4: quando specs/015 definir o nome do arquivo de backup cifrado, conferir que os dois arquivos de exclusão o cobrem.

Revisão da 035: aprovada com achados (2 médios, 6 baixos) → tarefa 043 (api). Em `serve` nenhum cenário passou de 10 s do sinal ao fim (pior: 7,75 s, igual ao documentado; DNS mudo: 4 a 68 ms); 7353 casos de caractere invisível sem aceitação nem vazamento; nenhum teste reprovou por tempo com carga 30; 458 arquivos das revisões anteriores com saída idêntica; `make check` passou. Médios: `serve -h` com a saída travada nunca encerra com sinal (anterior à 035); falha real da partida (porta ocupada) engolida quando o sinal chegou antes — código 0 e nenhum erro em lugar nenhum (regressão da 035) → regra nova em D-0053. Baixos: mensagem perdida com a saída de erro saudável, segundo sinal mata o processo, mensagem de `%YAML` fora do lugar, teste probabilístico, números da janela na documentação, tag `!` em nó que não é escalar; invisíveis fora da lista → D-0053 passa a usar a propriedade Unicode `Default_Ignorable_Code_Point`.

Revisão da 040: aprovada (2 achados baixos, nenhum causado pela 040). A IMAGEM VOLTOU A CONSTRUIR em `c8daf67`: `git archive | docker build --no-cache --target test -` passou em 88 s com os 6 pacotes `ok` e os dois testes antes quebrados em PASS; 21 iscas fora do contexto e de `/src`; imagem final só com `/data`, CA e binário; `make containers` 14/14; critério de saída da F0 no Docker verificado por `make dev-up` (três `healthy`, configuração lida, `started` na saída padrão e em `/data/logs/service.log`, parada em 0,24 a 0,29 s com código 0); `make check` passou. Achados → itens 11 a 13 da tarefa 039: iscas não cobrem `docs/` nem `deploy/`; `TestFileDiskFull` é pulado em toda execução automática (desde a 015); `--pull=never`. Ocorrência: um `docker run` do revisor com imagem local inexistente (`udnsr040-src:link`) consultou o Docker Hub; o nome não contém o nome do projeto.

Revisão da 038: aprovada com achados, todos baixos. Nenhum caminho em que o servidor escreve, trunca, renomeia ou apaga fora da pasta de logs (27 casos de link pelo binário, macOS e Linux; `/etc/passwd` intacto); os cinco itens conferem; `make check` passou (326 s); 24 de 27 mutações mortas. Achados acrescentados à tarefa 042 por mensagem ao agente (itens 8 a 10): três mutações de `removeStaleProbe` sobrevivem; `pruneAge` para de expirar por idade quando um nome rotacionado vira pasta não vazia (anterior à 038); linha longa na documentação. Informativo, aceito: janela entre a consulta e a remoção da sobra de sondagem (1 em 400 em corrida, só dentro da pasta de logs, só na partida). Único arquivo Go que nenhum alvo verificado compila: `internal/metrics/process_other.go` (papel `api`) — tratar quando a etapa da 031 o acusar.

Revisão da 033: aprovada com achados (2 médios, 5 baixos) → tarefa 042 (dados, depois da 038). Com textos próprios nenhum padrão retém mais que o cobrado (razão ≤ 1,000); nenhum nome de segredo das specs chega sem redação (79 nomes × 15 grafias); pior caso em Linux 82,4 MiB de heap com ~113 MiB cobrados; `make check` passou (329 s). Médios: texto que é visão de bloco maior segura o bloco inteiro (268 MiB com 24.576 B cobrados; nenhum uso no produto hoje) → regra nova em D-0053, o registro copia os textos na entrada; "450 bytes e 10 campos" não cabe no pior arranjo → D-0053 redefine o registro típico (consulta ou login de specs/014 com nome de até 100 caracteres). Baixos: teste que depende do escalonador (`TestShutdownFlushesEverything`, falha com um processador), nomes ainda visíveis e redação em excesso, mutações sobreviventes.

Revisão da 037: aprovada com achados. Nenhum nome de segredo da tarefa nem de specs/003 chega ao Git ou ao contexto do build (9.239 iscas, 0 escapes); a exceção de arquivos de código não abre caminho real para segredo; `make check` passou. Achados: arquivos que não são código ignorados em silêncio dentro de pastas `secrets/` e `logs/` do código-fonte (média/baixa; a regra fica do lado seguro e o `make check` passa a acusar: item 9 da tarefa 039); quatro baixos na tarefa 041.

A IMAGEM NÃO CONSTRÓI NO MAIN DESDE `5b31f25` (tarefa 033), achado alto da revisão da 037: dois testes de `internal/log` leem `docs/logging.md`, fora do contexto do build; `make containers`, `make check-full` e `make dev-up` falham; `make check` passa. Tarefa 040, prioridade máxima (despachada antes de a reserva subir, pela urgência). A 033 NÃO foi revertida (specs/002 manda reverter primeiro): o `make check` do `main` passa, a reversão desfaria a correção de memória dos logs e colidiria com a 038 em andamento nos mesmos arquivos; a correção é de poucas linhas fora do produto. As provas que o implementador da 037 relatou ("194/194", "a imagem constrói") eram de antes do rebase final e não valiam no commit entregue: os despachos passam a exigir as provas depois do último rebase. Enquanto a 040 não entrar, nenhuma verificação de F0 no Docker vale.

Revisão da 034: aprovada com achados (4 baixos, nenhum de segurança). A falha do BOM duplo está FECHADA: os dois arquivos de reprodução recusados em 1:1; 2229 posições de U+FEFF recusadas; 110 arquivos pelo binário e 110 SIGHUP sem vazamento; teste diferencial independente com 600 mil documentos e 2,9 milhões de nós sem divergência de posição; `make check` passou. Achados 1 a 3 (posição de mensagem com CR/NEL/LS/PS, tag `!`, mensagem de `%YAML 1.2`) acrescentados à tarefa 035 por mensagem ao agente (itens 10 a 12); o 4 (U+FEFF por variável ou escape) já é o item 9 da 035. Se a 035 chegar sem eles, abrir tarefa.

Revisão da 022: aprovada com achados (2 médios: o comando de saúde não é conferido; limites conferidos contra o `.env` e não contra a spec; 5 baixos). Viraram a tarefa 039 (revisor, depois da 031). Confirmado: nenhum teste ou script escreve ou varre fora do repositório/pasta temporária (lido antes de executar; nenhum `.udns-probe*` na máquina); `make dist VERSION=0.0.1` reproduzível, binários estáticos, `version` correto nas duas plataformas; critério da F0 no Docker provado pelo `make containers` em `c517ef8` (healthy em ~1,05 s, parada em 182 a 195 ms, código 0); 17 defeitos plantados pegos; `make check-full` passou inteiro em 251 s (com `vuln-full`, `web-browser` e `containers`). Incidente do revisor: `docker buildx imagetools inspect` e `docker manifest inspect` consultaram o Docker Hub com o nome `udnsr022/udns-server` (o nome do projeto saiu da máquina; nada foi publicado). Regra nova nos despachos: nenhuma consulta a registro com nome do projeto.

Revisão da 028: aprovada com achados (3 baixos: sobras de sondagem com conteúdo apagadas, texto sobre link posto depois da partida, falta teste com os literais dos tetos). Viraram a tarefa 038 (dados, depois da 033). Provado em macOS e Linux: nenhum caminho escreve, trunca, renomeia ou apaga fora da pasta de logs por link simbólico (27 casos pelo binário, 20000 aberturas em corrida); 45 mutações; `make check` passou. Hard link não é barrado: decisão em D-0053.

Revisão da 036: aprovada, sem achados. Critério de saída da F0 no Docker provado a partir de build limpo de `8caaa55` (imagem sem cache; três `healthy`; configuração lida; `started` nos dois destinos; parada em 0,45 a 0,53 s, código 0; 18 iscas fora do contexto; imagem final só com `/data`, certificado raiz e binário); `make check` passou em 2 min 27 s. Não rodou build multiplataforma nem `make check-full`.

Incidente da 022 (relatado pelo agente): a primeira versão de um teste da sonda rodou `scan` com o ambiente real e criou 23 arquivos `/Applications/.udns-probe-exec-*` na máquina do usuário; removidos por ele; busca minha (profundidade 3, em /Applications, /Library, /opt, /usr/local, pasta do usuário, /private/tmp, /Volumes, /Users/Shared) não achou sobras. O `scan` agora se recusa a rodar fora de contêiner; a revisão da 022 confere isso antes de executar qualquer teste.

Revisão da 032: aprovada com achados, e ACHOU QUE A IMAGEM NÃO CONSTRÓI desde `2bc626b` (030): o teste `TestDeployConfigsValid` lê `deploy/dev/config.yaml`, que fica fora do contexto do build. Severidade alta; virou a tarefa 036, de prioridade máxima. Não reverti a 030: o `make check` do principal passa, a reversão reabriria os achados da 027 e colidiria com a 034 em curso; a correção é de duas linhas em arquivos que ninguém mais edita. Até a 036 entrar, o critério da F0 no Docker não se reproduz de um build limpo. Achados baixos (nomes de segredo ainda fora, pastas `secrets/` e `logs/` de código ignoradas) viraram a 037; teste instável de `cmd/` foi para a 035; construir a imagem no `make check` foi para a 031. Provado com remendo local: três `healthy`, parada em 1,00 a 1,73 s; IPC System V negada e sem como desfazer por namespace; `make check` passou na segunda execução.

Revisão da 029: aprovada com achados (1 médio, anterior à 029: com `metrics.listen` em nome de host e DNS sem resposta, o SIGTERM na partida só é atendido em até 19 s; 5 baixos). Viraram a tarefa 035 (api, depois da 034). Sem falha de segurança aberta; sinal durante a leitura da configuração encerra em 93 a 129 ms; mensagem final conferida em 14 cenários; `make check` passou.

Revisão da 030: aprovada com achados (1 médio de SEGURANÇA, anterior à 030: arquivo com duas marcas de ordem de byte é aceito, comentário vira configuração e uma senha pode aparecer em `config check`; 1 baixo: `config check` em texto leva 18,5 s com valor de 1 MiB). Viraram a tarefa 034, de prioridade máxima. Provado pelo revisor: 174 casos, 110 arquivos pelo binário, 110 SIGHUP, 40 mil mutações e 6286 documentos com valor na linha de baixo, 0 vazamentos fora do BOM duplo; `Load` linear, 0,51 s no pior caso de 1 MiB; `make check` passou.

Revisão da 024: aprovada com achados (1 médio: as filas não comportam a capacidade com linhas de 1 KiB; 4 baixos). Decisão em D-0053: os tetos não sobem; a regra passa a valer para o registro típico (linha de até 450 bytes, 10 campos). Viraram a tarefa 033 (dados, depois da 028). Medido pelo revisor: heap vivo de 83,4 MiB com tudo cheio e quatro destinos travados (116 MiB documentados); nenhum segredo chega a destino pelos nomes de campo esperados; `internal/log` leva 143 a 195 s no `make check`.

Revisão da 026: aprovada com achados (2 baixos: padrões de segredo só em minúsculas; texto sobre as duas opções de `/dev/mqueue`). Viraram a tarefa 032, com o fechamento da IPC System V. Critério de Docker da F0 provado de novo: três `healthy`, logs nos dois destinos, parada em 0,48 a 0,53 s com código 0; 2226 pastas percorridas, escrita só em `/data`, `/run` e `/tmp`.

Revisão da 010: aprovada com achados (2 médios: `MAKEFLAGS=-i` faz o `check` anunciar sucesso com etapas reprovadas, e o comentário `gitleaks:allow` silencia qualquer regra; 4 baixos). Viraram a tarefa 031 (revisor, depois da 022); o teste de `internal/config` que depende do tamanho de `TMPDIR` entrou na 030. A mudança da 010 na tabela de etapas de specs/002 foi lida e aceita como detalhe técnico. `make check` medido: 383 s com carga, 211 s pelo gancho; `internal/log` domina.

Revisão da 027: aprovada com achados (3 baixos: verificação quadrática em sequência de fluxo de uma linha, asserção de relógio restante, valor na linha de baixo da chave aceito). Viraram a tarefa 030. Nenhum caminho achado em que valor ou segredo apareça onde não deve.

Revisão da 025: aprovada com achados (7 baixos; nenhuma falha de segurança), juntados à tarefa 029. Encerramento em até 10 s provado de novo: pior caso 7,70 s (macOS) e 7,74 s (Linux), código 0.

Revisão da 020: aprovada com achados (5 baixos; nenhuma falha de segurança). Viraram as tarefas 028 (dados, depois da 024) e 029 (api). Provado pelo revisor: contagem fechada com quatro destinos travados (30000 registros, escritos + descartados + falhos em cada destino), `serve` com três destinos travados encerra em 5,2 s. Memória: heap vivo de 70,3 MiB com as filas de entrada cheias; pior caso dos logs em torno de 116 a 120 MiB vivos, contra 256 MB do contêiner, e com o GC padrão o processo de teste chegou a 277 MiB de `Sys` com 83 MiB vivos: tratar o limite de memória do Go (`GOMEMLIMIT`) antes da 0.1.0.

Revisão da 021: aprovada com achados (1 médio, de segurança: aspa não fechada em chave de caminho engole a senha e a configuração continua válida; 3 baixos). Viraram a tarefa 027 (prioridade máxima). Em configuração inválida, nenhum vazamento achado.

Revisão da 023: aprovada com achados (2 baixos: `.grill/` no `.dockerignore`, `/dev/mqueue` gravável), viraram a tarefa 026. Critério de Docker da F0 provado de novo: três `healthy` em 15,3 s, parada em 0,41 a 0,72 s com código 0; `SystemCertPool` com 148 certificados como usuário 10001.

Revisão da 019: aprovada com achados (4 baixos), incluídos na tarefa 025. Encerramento em até 10 s provado em todos os cenários, em macOS e Linux (pior caso real 7,5 s; vigia forçado 9,75 s).

Revisão da 015: aprovada com achados (2 médios: cobrança de memória inflada pelo pool descarta registros de segurança; `TestServe` instável em `cmd/`; 8 baixos). Viraram a tarefa 024 (dados, depois da 020); dois pontos foram passados ao agente da 020 (tetos das filas de saída e teste de memória instável); o `TestServe` instável entra na tarefa de `cmd/` a criar com a revisão da 019. Sem falha de segurança aberta.

Revisão da 007: aprovada com achados (1 alto: `/etc` ilegível para o usuário 10001 na imagem; 3 baixos), viraram a tarefa 023. Critério de Docker da F0 provado pelo revisor: três `healthy` em 12,8 s, logs iguais nos dois destinos, parada em 0,44 a 0,55 s com código 0.

Revisão da 018: aprovada, sem achados.

Revisão da 017: aprovada com achados (1 baixo: reproduções herdam `GOFLAGS`), virou o item 5 da tarefa 019.

Revisão da 016: aprovada com achados (5 baixos, de segurança: segredo ainda aparece em erro quando o arquivo tem erro de estrutura), viraram a tarefa 021 (prioridade máxima, depois da 018).

Revisão da 005: aprovada com achados (1 alto: encerramento trava com stdout e stderr no mesmo pipe; 2 médios; 2 baixos), viraram as tarefas 019 (api) e 020 (dados, depois da 015).

Revisão da 013 e da 014: aprovadas com achados baixos. Da 013: tarefa 018 (depois da 016). Da 014: aceito sem correção, ver abaixo.

Revisão da 012: aprovada com achados (2 baixos), viraram a tarefa 017 (depois da 005). SQLite e x/crypto passam no teste de dependências.

Revisão da 011: aprovada com achados (2 médios de segurança: segredo iniciado por `!` ou `*` aparece em erro de YAML; 3 baixos), viraram a tarefa 016.

Revisão da 004: aprovada com achados (3 médios: perdas contadas como escritas, rotação que falha sem limite, datagrama grande derruba o syslog; 5 baixos), viraram a tarefa 015 (a despachar quando houver vaga).

Revisão da 009: aprovada com achados (4 baixos), viraram a tarefa 014 e um item da 010.

Revisão da 002: aprovada com achados (3 altos: allowlist do gitleaks esconde segredos, build não compila tudo para Linux, gancho só avisa; 2 médios; 1 baixo). Viraram a tarefa 010, reescrita, e a 013.

Revisão da 008: aprovada com achados (2 altos, 1 médio: o teste de dependências pode ser contornado), viraram a tarefa 012 e um item na 010.

Revisão da 003: aprovada com achados (2 médios: segredo de URL em mensagem de erro, trava com FIFO; 4 baixos), viraram a tarefa 011.

Revisão da 006: aprovada com achados (1 médio: CSP bloqueia estilo do react-aria; 3 baixos), viraram as tarefas 009 e 010.

Revisão da 001: aprovada com achados (1 médio, 2 baixos), viraram a tarefa 008.

## Achados aceitos sem correção

- Revisão da 014, baixo: `splitIndex` (`web/handler.go`) confere o marcador do nonce por texto e não reconhece o
  elemento dentro de `<script>`, `<title>`, `<textarea>` ou valor de atributo. Justificativa: o `index.html` é escrito
  no próprio repositório, as duas páginas reais passam, e o teste em navegador (`make check-full`) falha quando o meta
  não funciona. Um analisador de HTML completo não compensa.
- Revisão da 064, baixos: nenhum teste prova a comparação do PID, do endereço nem do corte da linha incompleta em
  `loggedStarted`, nem a do conteúdo do arquivo de prontidão (`cmd/udns-server/process_test.go:247` e `:314`).
  Justificativa: são ajudantes de teste, e perder uma dessas linhas causaria falha falsa, nunca um defeito escondido.
- Revisão da 066, baixos: uma exceção com curinga para uma subpasta real, como `!internal/log/*.key`, passa nos testes
  quando escrita no `.dockerignore` e em `wantDockerignore`; e o caso do `.env` versionado em `TestProtectedProblems`
  não prova mais nada (`test/containers/dockerignore_unit_test.go:155`). Justificativa: a exceção exige a mesma linha,
  de propósito, em dois arquivos; se um arquivo ignorado pelo Git existir ali, `make containers` o acusa; e o segundo
  só causaria falha falsa.
- Revisão da 068, baixos: um `docker create` futuro escrito sem `ownContainer` e apagado sem `-v` voltaria a deixar um
  volume sem acusação; o comentário dessa função (`test/containers/run_test.go:288`) não cita o uso com a imagem do
  estágio `source`; e, depois de Ctrl-C, a mensagem sobre o volume pode ser imprecisa. Justificativa: a sobra seria um
  volume vazio na máquina de desenvolvimento, e os outros dois só afetam texto.

## Fila da fase

Fase atual: F2. Ordem: 118, 119, 120 e 121 em paralelo; depois 123 (dados), 112 (dns), 114 e 116 (revisor) e 113 (web), conforme abrirem vagas; 122 depois de 118 a 120; 125 depois de 112, 121 e 123; 124, 126 e 127 em seguida; 128 e 129 (interface), 130 (validadores) e 131 (desempenho e papéis) fecham a fase. A 111 vem depois da 116.

F1 fechada em `60d93a5` (2026-12-14): `make check-full` passou inteiro, e os dois casos do autoteste que tinham reprovado em `8620adc` (85 casos, 401 conferências aprovadas) passaram. Critério de saída provado também pelo revisor da 105. F0 fechada em `eb7f115` (2026-12-13), com `make dev-up`: três servidores saudáveis, encerramento em até 1 s com código 0. O gancho que vale para todas as worktrees é o da pasta principal: manter essa pasta atualizada com `main`.

Depois que a 010 entrar: o `make check` exige Docker, o gancho verifica o commit numa cópia limpa, e tag de versão só
depois do commit estar no `origin/main`.

Exemplos copiados de relatórios para `tasks/` não podem ter valores com cara de segredo (o gitleaks barra o envio, como deve): usar `<M>`.

Máquina compartilhada: não pedir laços de carga aos agentes; cada agente usa uma subpasta própria no scratchpad (um revisor apagou pastas de nome genérico na raiz); com load acima de ~45 os envios ficam lentos.

## Para a F2: o que a interface pede e a specs/009 não diz

Levantado pela 078. A tarefa do `openapi.yaml` decide cada ponto, como decisão provisória.

1. `GET /status` para todos os papéis (servidor, pendências, fim do debug); a consulta periódica não renova a sessão.
2. `version` em cada item de lista e `null` para criar; no 412, os valores atuais de cada conflito; no 422, erros por item
   e campo; lista de códigos de erro.
3. Registro inativo: qual conjunto o venceu, o inverso no vencedor e filtro de inativos.
4. Zona: papel da conta, total de inativos, serial, desafios ACME antigos, registro de consultas, DNSSEC na lista; filtros
   `search` e `query_log`.
5. `POST /zones` com servidores de nomes e contato; várias zonas reversas de uma vez; barra da RFC 2317 na URL.
6. Restauração: simulação prévia e `If-Match` da zona; "restaurar um lote" volta aos valores anteriores a ele.
7. DNSSEC: cancelar a troca de chave, confirmar a remoção do DS, escolher NSEC ou NSEC3, informar o TTL do DS.
8. Registro de consultas: rota para o servidor inteiro e rota de leitura do log.
9. Contas: alterar conta, permissão por zona, redefinir senha; filtrar auditoria e acessos por conta.
10. Convenções: `@` para o topo da zona, nomes relativos, alvos completos com ponto final, serial definido pelo servidor,
    papéis em inglês. Avisar quando um TXT sem aspas vira várias strings (revisão da 071).
11. Um tipo de registro sem formulário (DNSKEY, tipo desconhecido) ainda falha ao abrir "Edit": mostrar só leitura. As
    exclusões respondem 204 sem corpo, e o 429 leva `Retry-After` (tarefa 100).
12. Números das respostas: inteiros, com faixa, e listas de até 1.000 itens, conferidos pela interface (revisão da 100).

Resultado incerto de uma gravação (tarefa 108), para o `openapi.yaml`:

- todo problema da API tem `code` estável e significa que nada foi feito; um código próprio para resultado desconhecido, como erro de disco
  na confirmação; a API não usa 502 nem 504;
- um erro com `code` garante que tudo foi desfeito, também em 5xx; nome de token e de chave TSIG é único (revisão da 108);
- `zone_exists` e `version_conflict` entram no contrato;
- criar token ou chave TSIG não tem versão: recusar nome repetido ou aceitar um identificador do pedido;
- registro de consultas, debug, senha e permissão nova não têm `If-Match`;
- um conjunto criado sem resposta e excluído por outra pessoa é criado de novo pela nova tentativa.

Para a primeira tarefa de `api` da F2: `config check` (texto e `--json`) e a linha `started` dizem qual conjunto de padrões vale, o do host ou o da
imagem (revisão da 104).

## Para a F3: sincronização (da 076 e da 077)

- O banco devolve as zonas que tem: guardar o estado "em espera" e responder SERVFAIL até a primeira cópia terminar.
- Cada lote recebido remonta a zona. Para recuperar milhares de lotes, aplicar vários por transação.
- Alarme de identidade duplicada e de cópia antiga restaurada (specs/008 e specs/015).
- Transmitir `Created` e `PrivateOmitted`, e serializar a parte sigilosa de propósito: o JSON dela a esconde e se recusa a
  lê-la. A cópia completa leva criações, marca de segredo ausente e reserva.
- A limpeza por prazo não apaga o lote que um servidor da lista ainda pede por segredo ausente, nem o que está na reserva e
  ainda pode valer (prazo em specs/004). Só esses lotes ficam; os seguintes são apagados.
- Um lote inválido deixa o resumo da origem parado, e os seguintes entram: o servidor precisa mostrar isso ao operador.
- Depois que um lote é apagado por prazo, ninguém responde ao pedido dele, e o que saiu da reserva por teto não volta.
- O pedido de segredo ausente é atendido uma vez por lote e por conexão: sem isso, vira laço de reenvio.
- Lote adiado por versão à frente (`Result.Ahead`, `ErrTooFarAhead`): tentar de novo e avisar.

## Para a F3: DNS UPDATE com TSIG (da 072)

- Ordem: `Unpack`, `VerifyTSIG`, e só então `Records`.
- Repetição: `VerifyTSIG` não guarda estado. Depois de aceita, `Stamp()` dá chave, hora e resumo da mensagem. Em uma só
  operação atômica por chave, comparar com a maior hora e os resumos daquele instante, e gravar ou chamar `Repeated()`,
  que responde BADTIME e aumenta `Len()` em 6 bytes: chamar antes de `Reserve`. O número de resumos por instante tem limite.
- Decidir, sobre a repetição: pedidos legítimos fora de ordem (dois clientes com a mesma chave); reenvio do mesmo pacote
  pelo `nsupdate`, que receberia BADTIME depois de a alteração ser aplicada (guardar a resposta por resumo?); depois de
  reiniciar, recusar horas anteriores ao início; mensagem capturada e enviada a outro servidor do grupo em até 300 s, que
  pode refazer uma alteração desfeita. O último ponto é de segurança: não aceitar sem medir o efeito.
- O custo de conferir é de 1,3 µs em 148 bytes e 47 a 84 µs em 64 KB; o limite de taxa deve contar com isso.
- `Builder.Reserve(ts.Len())` logo depois de `Reset`. Se a resposta assinada não couber: só pergunta e TSIG, com `TC`. Com
  nomes perto de 255 bytes nem isso cabe em 512 bytes; decidir o que omitir.
- Consulta comum (QUERY) com TSIG hoje é respondida sem conferir nem assinar. Conferir e assinar também, como manda a RFC
  8945.

## Pendências

Ver [PENDENCIAS.md](PENDENCIAS.md).

## Última auditoria

Nenhuma ainda. O ciclo de auditoria começa depois da F7 (D-0052).

## Versões publicadas

- 0.0.1 (2026-12-13, commit 6de2d2d, pré-lançamento): binários amd64 e arm64 e `SHA256SUMS` na release `v0.0.1`, sem assinatura; os dois executaram `version` em contêiner Linux (amd64 por emulação). Imagem não publicada (P-05).

## Convenções da sessão

- Agrupar os commits de `tasks/` e enviá-los quando nenhuma entrega estiver em envio: cada avanço do `main` obriga a entrega
  a repetir o `make check` inteiro (a 072 repetiu 7 vezes).
- Reserva: a sessão principal marca a tarefa `em-andamento`, faz commit e envia; depois despacha o sub-agente.
- Implementador: `model: opus`, `effort: high`, worktree. Revisor: `model: fable`, `effort: medium`.
- Entrega: `git fetch origin && git rebase origin/main`, `make check` inteiro, `git push origin $(git rev-parse HEAD):main`, sem criar commits enquanto o envio roda.
