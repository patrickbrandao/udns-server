# Análise 01 — Recursos não implementados ou parciais no núcleo
Data: 2026-12-22 · Commit: 489635d · Escopo: specs 000, 001, 005, 006, 007, 008, 013, 017 e 018, contra
`internal/dns`, `dnssec`, `server`, `store`, `sync`, `geoip` e a ligação em `cmd/udns-server`.

## Resumo
Nenhum requisito dessas specs está ausente, e todo código examinado está ligado ao processo real. Três estão
parciais, com efeito visível. A conciliação perde um lote quando a gravação falha por um erro local passageiro, e só
o recupera ao reconectar. Um servidor novo não entra em um grupo cuja cópia completa passa de 128 MiB. Uma view não
consegue trocar um CNAME por um endereço, nem o contrário. As respostas DNS, o DNSSEC, o DNS UPDATE, o DoT e o DoH
se comportaram como as specs pedem em um servidor real, consultado com `dig` e `nsupdate`.

| Severidade | Quantidade |
|---|---|
| Crítica | 0 |
| Alta | 0 |
| Média | 3 |
| Baixa | 3 |
| Informativa | 1 |

As provas rodaram em macOS arm64, em cópia do commit, com a máquina dividida com outros agentes. Os tempos têm ruído.

## Achados

### 01-01 — Lote que falha por erro local passageiro não é reenviado na mesma conexão
- **Severidade:** média · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/sync/peer.go:785-804` (`handleApplyError`, ramo `default`) e `:878-886` (`pushNeeded`)
- **Spec/decisão:** specs/008 RF-01, RF-02 e RF-03; specs/001, falha "Banco sem espaço ou com erro de escrita"
- **Situação:** novo. O `CHANGELOG.md` registra a correção de `ErrFull` e `ErrIO` só para os lotes adiados por relógio
  (`retryDeferredBatches`). O caminho normal ficou sem ela.
- **Problema:** quando `store.Apply` falha com `ErrFull`, `ErrIO` ou prazo esgotado, quem recebe só escreve um erro no
  log. Não guarda o lote, não pede de novo e não fecha a conexão. Quem envia parte de `max(peerSeq, sentSeq)`, e
  `sentSeq` avançou no envio. O resumo periódico mostra a falta, mas não recua `sentSeq`.
- **Evidência:** teste com três servidores. O banco de `n2` ficou sem espaço por 1 segundo (`PRAGMA max_page_count`)
  enquanto `n1` gravava um TXT de 23 KB. Depois o espaço voltou:
  ```
   5s: n3 has it=true, n2 has it=false, n2 later edits=true/true, n2 state=delayed pending=4 warnings=[]
  20s: n3 has it=true, n2 has it=false, n2 later edits=true/true, n2 state=delayed pending=10 warnings=[]
  ```
  Edições posteriores chegam, a perdida não. Em 20 segundos passaram cerca de 200 sinais de vida (100 ms no teste). Com
  dois servidores, fechar a conexão à força trouxe o lote.
- **Impacto:** `n2` responde dados antigos por tempo indefinido, até a conexão cair ou um dos lados reiniciar. O único
  sinal é o estado "atrasado", sem aviso que diga a causa, e uma linha de erro no log. O contador de pendentes cresce,
  porque o resumo daquela origem para na falta. Por leitura, os lotes não confirmados também deixam de ser apagados.
- **Sugestão:** tratar o erro local passageiro como os lotes adiados (guardar e repetir), ou encerrar a conexão com
  espera, para que a reconexão recupere o que falta.

### 01-02 — Servidor novo não conclui a primeira cópia acima de 128 MiB
- **Severidade:** média · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/sync/types.go:133-134`, `internal/sync/peer.go:397` e `:410` (quem recebe);
  `internal/store/snapshot.go:471` (quem envia, sem limite)
- **Spec/decisão:** specs/008 RF-02 e "Formação do grupo", item 2; specs/000, fluxo 2
- **Situação:** novo. O limite não está nas specs, em `docs/sync.md` nem em `tasks/ESTADO.md`. A análise 06 chegou ao
  mesmo fato de forma independente (06-02, severidade alta).
- **Problema:** a cópia completa leva todo o histórico guardado, 90 dias por padrão. Quem recebe encerra a conexão ao
  passar de 128 MiB, e tudo recomeça na conexão seguinte. O mesmo vale para um servidor que volta depois que os lotes
  de que precisa já foram apagados.
- **Evidência:** mesma sequência de edições em um TXT de cerca de 28 KB, com um servidor novo em seguida:
  ```
  1700 edições: snapshot 127 MB → n2 state=synchronized firstCopy=true em até 5 s
  1760 edições: snapshot 132 MB → n2 state=waiting firstCopy=false durante os 50 s do teste
  ```
  Uma edição pequena ocupa 468 bytes na cópia; em lotes grandes, 319 bytes por conjunto. O limite chega com cerca de
  290 mil edições pequenas em 90 dias (3,2 mil por dia), ou com menos de 2 mil edições de conjuntos grandes.
- **Impacto:** o servidor novo fica em espera e responde SERVFAIL sem fim. Pela conta, um editor de uma única zona leva
  o grupo a esse estado com menos de 2 mil edições. O teste gravou direto no banco, e não pela API.
- **Sugestão:** aplicar a cópia por partes, sem limite do total, ou enviar o histórico à parte. O valor de qualquer
  limite deve ir para a spec e aparecer como aviso antes de ser atingido.

### 01-03 — View não troca CNAME por outro tipo, e o conflito entre views não é resolvido
- **Severidade:** média · **Categoria:** recurso ausente
- **Confiança:** provado por execução
- **Onde:** `internal/store/zones.go:216-261` (`loadViewZone` mescla por nome e tipo);
  `internal/store/apply.go:1053` (`settleName` só compara conjuntos da mesma view)
- **Spec/decisão:** specs/017 ("Uma view contém só os conjuntos que mudam; o resto vem da padrão"); specs/008, "Quem
  vence", item 2; D-0017
- **Situação:** novo. `docs/views.md` não cita o limite.
- **Problema:** o conjunto da view substitui só o do mesmo tipo. Se a padrão tem `www CNAME` e a view define `www A`, a
  mescla fica com os dois, e a edição é recusada. Não há como ocultar um conjunto na view.
- **Evidência:** no servidor real, pela API:
  ```
  PUT       www  CNAME cdn.other.test.  -> 200
  PUT loc   www  A 10.0.0.2             -> 422 invalid_zone: A name with a CNAME record cannot have [...]
  PUT       app2 A 192.0.2.2            -> 200
  PUT loc   app2 CNAME int.other.test.  -> 422 invalid_zone
  PUT loc   later CNAME x.other.test.   -> 200
  PUT       later A 192.0.2.3           -> 422 invalid_zone   (a view bloqueia a edição da padrão)
  ```
  Com dois servidores separados, um grava `x A` na padrão e o outro, `x CNAME` na view. Ao reconectar, os dois ficam
  ativos em ambos, e a view tem um problema impeditivo (`a CNAME record cannot have records of other types`). A
  consulta por A recebe o CNAME. Os servidores convergem, mas nenhum conjunto é marcado como inativo.
- **Impacto:** um uso comum de views não funciona: CDN por CNAME para o público e endereço interno para a rede local.
  No conflito por sincronização, a regra de "vence o mais novo, com aviso" não se aplica.
- **Sugestão:** depende do usuário, porque toca o contrato das views. A spec precisa dizer o que um conjunto da view
  faz com os outros tipos do mesmo nome.

### 01-04 — Servidor que volta com muitos lotes pendentes é tratado como lento
- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/sync/peer.go:942` (envio sem espera) e `:155-180` (`dropSlow`)
- **Spec/decisão:** specs/008, "Servidor lento" e RF-02
- **Situação:** novo quanto ao efeito; a queda por fila cheia é prevista na spec e em `docs/sync.md`
- **Problema:** a recuperação enfileira lotes na velocidade de leitura do banco, em uma fila de 256 quadros. Quem recebe
  grava com `fsync` e fica para trás, então a conexão cai mesmo com o servidor saudável.
- **Evidência:** latência simulada de 50 ms por sentido e valores padrão de produção:
  ```
   300 lotes: 0 quedas, 0,1 s     1000 lotes: 0 quedas, 0,1 s     5000 lotes: 6 quedas, 5,6 s
  ```
- **Impacto:** a recuperação sempre avançou e terminou. O custo é tempo, reconexões e uma métrica de servidor lento
  que não indica defeito.
- **Sugestão:** na recuperação, esperar espaço na fila por um tempo limitado, como já faz a cópia completa.

### 01-05 — DNS UPDATE recusa a mensagem inteira quando CNAME encontra outro tipo
- **Severidade:** baixa · **Categoria:** spec obscura
- **Confiança:** provado por execução
- **Onde:** `internal/server/update.go`, aplicação do lote; `docs/dns.md:365`
- **Spec/decisão:** specs/013 RF-01 ("conforme a RFC 2136")
- **Situação:** já conhecido em `docs/dns.md`; ausente na spec
- **Problema:** a RFC 2136, seção 3.4.2.2, manda ignorar em silêncio o acréscimo de um CNAME a um nome com outros tipos,
  e o contrário, e aplicar o resto. Aqui a mensagem toda recebe REFUSED.
- **Evidência:** `update add up 300 CNAME www` junto com `update add up2 300 A 192.0.2.80`, com `up A` já existente,
  devolveu `REFUSED`, e `up2` não foi criado.
- **Impacto:** um cliente que conte com o comportamento da RFC perde as outras mudanças. Clientes ACME não são afetados.
- **Sugestão:** depende do usuário: registrar a exceção em specs/013 ou seguir a RFC.

### 01-06 — Rede IPv4 escrita como IPv6 é aceita em uma view e nunca corresponde
- **Severidade:** baixa · **Categoria:** robustez
- **Confiança:** provado por execução
- **Onde:** `internal/store/views.go:100-135` (`normalizeViewData`) e `:191-199` (`Match`)
- **Spec/decisão:** specs/017
- **Situação:** novo
- **Problema:** `Match` converte a origem `::ffff:a.b.c.d` para IPv4, mas a rede gravada não é convertida. A isenção do
  limite de respostas faz essa conversão (`internal/server/limit.go`, `newLimiter`).
- **Evidência:** a view com `::ffff:127.0.0.0/104` e prioridade 1 foi criada com 201. A consulta de `127.0.0.1` a um
  nome que só existe nela recebeu NXDOMAIN.
- **Impacto:** o operador vê uma view válida que ninguém usa, sem aviso.
- **Sugestão:** converter para IPv4 na gravação, ou recusar.

### 01-07 — As duas versões do protocolo de sincronização são iguais, e o teste entre versões usa o mesmo binário
- **Severidade:** informativa · **Categoria:** spec obscura
- **Confiança:** provado por leitura; a compatibilidade real, por execução
- **Onde:** `internal/sync/types.go` (versões 2 e 1), `internal/sync/peer.go:42` e `:103` (`protoVersion` é guardada e
  nunca lida), `test/sync/scenarios.go:1021`
- **Spec/decisão:** specs/008, "Compatibilidade" e último critério de aceite; D-0034
- **Situação:** novo
- **Problema:** o protocolo nasceu com a versão 2, e nenhum software falou só a 1. O número não mudou quando a 0.2.0
  acrescentou as views. O teste de compatibilidade abre o motor atual limitado à versão 1, e não um software anterior.
- **Evidência:** grupos de dois servidores com binários compilados das tags. Zona, view e registros passaram nos dois
  casos, sem lote recusado:
  - 0.1.0 com 0.2.0: o 0.1.0 responde a padrão, por não conhecer views, e passa a usar a view depois de atualizado;
  - 0.2.0 com o commit atual: tudo igual nos dois.
- **Impacto:** nenhum hoje. Uma mudança futura de formato pode passar no teste e falhar entre versões reais. Durante a
  atualização para a 0.2.0, servidores diferentes respondem diferente a quem está em uma view, sem aviso.
- **Sugestão:** testar com o binário da minor anterior, e dizer na spec quando o número do protocolo muda.

## Rastreabilidade

"Execução" indica prova nesta análise. "Teste do projeto" indica teste existente que rodei na cópia. "Leitura" indica
código conferido até o ponto em que é acionado, sem execução.

| Requisito | Onde está | Situação | Base |
|---|---|---|---|
| 000 RF-01 zonas por UDP e TCP | `parts.go` `startDNS` | completo | execução (diretas); leitura (reversas) |
| 000 RF-02 e 006 RF-01 assinar zonas | `internal/dnssec`, `parts.go` `signZones` | completo | execução |
| 000 RF-03 e 008 RF-01 a RF-03 sincronizar | `internal/sync`, `cmd/udns-server/sync.go` | parcial | 01-01, 01-02 |
| 000 RF-04 editar em qualquer servidor | `store.Commit` | completo | execução |
| 000 RF-05, RF-06 e RF-09 interfaces, contas e backup | — | não avaliado | outras análises |
| 000 RF-07 ACME por API e DNS UPDATE | `server/update.go`, `sync.go` | completo | execução, sem emissor ACME |
| 000 RF-08 e 007 RF-04 histórico e restauração | `store/restore.go` | sem falta aparente | leitura parcial |
| 001 RF-01 sem serviços externos | binário único | completo | execução |
| 001 RF-02 falhas isoladas do DNS | `serve.go` `wait` | completo | leitura |
| 001 RF-03 respostas da memória | `respond.go`, `ServedSnapshot`, `tsigKeyLookup` | completo | leitura |
| 005 tabela de respostas | `server/respond.go`, `dns/zone.go` | completo | execução; SERVFAIL por leitura |
| 005 até 8 CNAME, laço, alvo em outra zona | `dns/zone.go`, `respond.go` | completo | execução |
| 005 `TC` sem registros e repetição por TCP | `listen.go`, `tcp.go` | completo | execução |
| 005 `TC` com glue parcial em TCP | `respond.go` | completo | leitura |
| 005 RF-04 limites por rede | `server/limit.go` | completo | execução: de 100 iguais, 20 com dados e 40 com `TC` |
| 005 validação de zonas | `dns/zonecheck.go`, `store/edit.go` | completo | execução parcial |
| 006 RF-02 ciclo da chave | `server/dnssec.go`, `waits.go`, `store/dnssec.go` | completo | teste do projeto |
| 006 RF-03 renovação, 60 dias | `server/renew.go` | completo | teste do projeto (`TestSixtyDays`) |
| 006 RF-04 NSEC3 e NSEC | `server/proof.go` | completo | execução, nas duas formas |
| 006 aviso em `ip6.arpa` | `internal/api/dnssec.go:105-127` | completo | leitura |
| 007 RF-01 a RF-03 lote, versão, edição antiga | `store/apply.go`, `edit.go`, `version.go` | completo | leitura |
| 007 RF-05 segredos cifrados | `store/masterkey.go` | não avaliado | análise 06 |
| 008 RF-04 e RF-05 segredo do grupo | `sync/peer.go`, `sync.go` `reloadSync` | completo | teste do projeto |
| 008 RF-06 servidor lento | `sync/peer.go` | completo | 01-04, efeito colateral |
| 008 regra do CNAME | `store/apply.go` `settleName` | parcial | não vale entre views (01-03) |
| 008 retirada de servidor | `sync/engine.go` | completo | leitura |
| 008 versões vizinhas | `sync/protocol.go` | completo | execução (01-07) |
| 013 RF-01 UPDATE e pré-requisitos | `server/update.go`, `dns/update.go` | completo, com exceção | execução (01-05) |
| 013 RF-02 e RF-03 TSIG e chave restrita | `server/update.go` | completo | execução |
| 013 aviso de TXT ACME antigo | `web/src/pages/zone/ZoneLayout.tsx:242` | completo | leitura |
| 017 views por rede e prioridade | `store/views.go`, `respond.go:833` | parcial | 01-03, 01-06 |
| 017 views por país e recarga da base | `internal/geoip`, `cmd/udns-server/geoip.go` | completo | teste do projeto |
| 017 DNSSEC por view, com negação | `store/zones.go`, `server/signer.go` | completo | execução |
| 018 RF-01 DoT | `listen.go` `openDoT` | completo | execução (TLS 1.3, ALPN `dot`) |
| 018 RF-02 e RF-03 DoH, GET e POST | `internal/api/doh.go` | completo | execução |

## Verificado sem problemas
- **Respostas** com `dig`: NXDOMAIN, ausência de dados, nome só como pai, curinga e
  curinga bloqueado por nome existente.
- **Delegação:** referência com glue e sem `AA`; DS respondido pela zona pai.
- **CNAME:** cadeia, laço, alvo inexistente (NXDOMAIN), alvo em delegação e em curinga; cadeia de 12 parada em 8.
- **Recusas:** AXFR, IXFR, classe CH e zona desconhecida (REFUSED); NOTIFY (NOTIMP); EDNS versão 1 (BADVERS).
- **Mensagens inválidas:** duas perguntas e bytes sobrando (FORMERR); `QR` ligado (sem resposta).
- **DNSSEC:** 25 perguntas com NSEC e 6 dentro de uma view com NSEC3, aprovadas por `internal/dnssec/validate`. É um
  validador do próprio projeto, escrito à parte do código que assina.
- **DNS UPDATE** com `nsupdate`: as cinco formas de pré-requisito, com o código certo nas quatro
  falhas testadas; valores somados; NOTZONE; SOA e NS da raiz preservados; chave restrita recusada fora de
  `_acme-challenge`.
- **DoH atrás de proxy:** a view segue o IP de `X-Forwarded-For`; HTTP sem proxy confiável recebe 403.
- **Troca de chave:** testes de ciclo completo, sorteio de ações, saltos de relógio e 60 dias passaram na cópia.
- **Ligação no processo:** assinador com o grupo real, chaves TSIG, GeoIP, retenção com confirmações dos pares, DoT, DoH
  e SIGHUP estão ligados em `cmd/udns-server`.

## Não verificado
- Comparação com outros servidores DNS e validadores independentes: exige Docker, proibido nesta sessão. O `delv` da
  máquina não tem suporte criptográfico.
- Emissão real por ACME, carga (RNF-01 a RNF-04), fuzzing longo e quedas durante a gravação.
- Troca de chave em servidor real: as esperas são de uma hora ou mais. Só os testes com relógio simulado rodaram.
- País com uma base MMDB real. Usei só os testes do projeto.
- Comportamento em Linux. Tudo rodou em macOS.
- Leitura linha a linha de `store/migrate.go`, `store/restore.go`, `server/tcp.go`, `internal/dnssec` e do decodificador
  MMDB.

## Fora do escopo
- RAM: a fila de saída tem 256 quadros de até 4 MB por par, e quem recebe junta a cópia completa inteira em memória.
- CPU: DNS UPDATE com pré-requisitos lê a zona inteira do banco, e lê de novo na vez de gravar.
