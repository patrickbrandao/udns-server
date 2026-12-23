# Análise 07 — Performance e uso de CPU

Data: 2026-12-22 (medições encerradas em 2026-12-23) · Commit: 489635d · Escopo: consulta DNS, DNSSEC, zonas em
memória, SQL, API, sincronização, views, backup e trabalho ocioso. RAM e disco ficam com a análise 08.

## Resumo

O caminho da consulta tem folga sobre a meta de 10 mil consultas/s: cerca de 8 a 29 µs por resposta e 88 mil
consultas/s com `GOMAXPROCS=1`, em macOS e loopback. Não encontrei reassinatura completa por edição pequena.
O maior desperdício está na sincronização: cada mensagem `have` leva a lista completa de chaves DNSSEC servidas. Com
500 zonas, um registro alterado gera cerca de 0,5 MB de `have` no grupo, contra 412 bytes por lote. Os demais
achados crescem mal fora do caso comum: views em zonas grandes, coleta de métricas e limpeza diária.

| Severidade | Quantidade |
|---|---|
| Crítica | 0 |
| Alta | 0 |
| Média | 1 |
| Baixa | 4 |
| Informativa | 1 |

Ambiente: Apple M4 Pro, 12 núcleos, macOS, Go 1.27.5, máquina dividida com outros agentes (carga de 2 a 18). Os
tempos absolutos têm ruído e não representam uma vCPU de servidor. Contagens, bytes e proporções são mais confiáveis.
O binário medido saiu de uma cópia, com pprof e um contador de quadros acrescentados.

### Prioridade pelo ganho na carga-alvo

1. 07-01: gargalo medido, na escala-alvo, sem depender de configuração rara.
2. 07-02: ganho grande só para quem usa views em zonas de 10 mil registros ou mais.
3. 07-03 e 07-04: correções localizadas; o efeito na escala-alvo é pequeno.
4. 07-05 e 07-06: sem ganho na carga-alvo.

## Achados

### 07-01 — Cada `have` repete a lista completa de chaves DNSSEC servidas

- **Severidade:** média · **Categoria:** CPU (e rede)
- **Confiança:** provado por execução
- **Onde:** `internal/sync/engine.go:1643` (`localServedKeys`), `internal/sync/engine.go:1601` (`buildHave`),
  `internal/sync/peer.go:215` (`sendHave`), `internal/sync/peer.go:309` (a cada ping),
  `internal/sync/peer.go:674` e `:708` (a cada grupo de lotes recebido)
- **Spec/decisão:** specs/008, "Interfaces e contratos": `have` contém o "resumo (maior sequência por origem) e lotes
  com parte sigilosa ausente". Os campos `served`, `state` e `waiting` não constam da tabela.
- **Situação:** novo. `ESTADO.md` cita `Engine.Served` só pela correção funcional.
- **Problema:** a mensagem que confirma um lote leva uma entrada por zona, view e chave assinada, mesmo sem mudança
  de chave. Ela sai a cada 5 s para cada par e a cada grupo de lotes recebido, inclusive os já conhecidos que chegam
  repassados por outros servidores. Montá-la copia e ordena todas as zonas (`SecureZones`).
- **Evidência:** grupo de 5 processos em 127.0.0.1, 500 zonas assinadas, 50 mil registros:

  | Situação | Medida |
  |---|---|
  | Tamanho de um `have` | 35,7 KB (cerca de 71 bytes por zona) |
  | Ocioso, por servidor | 48 `have` em 60 s: 1,7 MB por minuto, ou 2,5 GB por dia enviados |
  | 100 edições de 1 registro | 1.552 `have` dos 4 receptores; cerca de 14,8 por edição sem os periódicos |
  | 150 edições de 1 registro | 2.246 `have`; cerca de 14,7 por edição |
  | Tráfego por edição, no grupo | cerca de 530 KB de `have`; cada lote tem 412 bytes |
  | CPU de um receptor | 9 a 10 ms por edição, incluindo uma coleta de `/metrics` |

  No perfil de um receptor, `sendHave` somou 17% das amostras e a leitura de quadros, 7%.
- **Impacto:** o tráfego cresce com zonas × edições × pares. A 10 edições/s, a conta dá cerca de 1,3 MB/s enviados por
  receptor. A CPU ociosa segue baixa (menos de 1% de um núcleo), e a meta de propagação não foi afetada no teste. Em
  servidor com franquia de tráfego, o custo ocioso chega a cerca de 74 GB por mês. O limite de quadro de 4 MB
  comportaria perto de 58 mil entradas, longe da escala-alvo.
- **Sugestão:** enviar a lista só na conexão e quando mudar, e confirmar lotes apenas com o resumo. A forma da
  mensagem é contrato do protocolo de sincronização: depende do usuário, assim como registrar os campos na spec 008.

### 07-02 — Uma edição reconstrói por inteiro as views da zona, dentro da transação de escrita

- **Severidade:** baixa · **Categoria:** CPU
- **Confiança:** provado por execução
- **Onde:** `internal/store/zones.go:357` (`renew`), `:496` (`whole: true`) e `:216` (`loadViewZone`)
- **Spec/decisão:** specs/017 RNF-01 (metas com 5 views por zona); escrita na API em até 300 ms (docs/performance.md)
- **Situação:** novo
- **Problema:** a zona padrão recebe só o remendo da edição. Cada view nomeada é remontada por inteiro, mesmo quando
  um único registro muda. O custo é proporcional a views × registros, e a única vaga de escrita fica ocupada.
- **Evidência:** mediana por edição de um TXT, em 15 edições, incluindo a leitura prévia do item:

  | Registros na zona | Sem DNSSEC: 0 / 1 / 5 / 32 views | Com DNSSEC: 0 / 1 / 5 / 32 views |
  |---|---|---|
  | 1 mil | 0,38 / 0,57 / 1,28 / 4,63 ms | 0,52 / 0,94 / 2,02 / 8,59 ms |
  | 10 mil | 0,76 / 2,22 / 6,92 / 33,3 ms | 1,73 / 3,71 / 12,3 / 61,0 ms |
  | 50 mil | 2,35 / 11,6 / 34,5 / 168 ms | 7,63 / 18,9 / 61,9 ms / não medido |

  As assinaturas por edição foram 1, 2, 7 e 37: a assinatura é incremental. O que pesa é a remontagem.
- **Impacto:** nenhuma meta foi violada aqui. Com 50 mil registros e 5 views, cada servidor faz cerca de 16
  edições separadas por segundo nessa zona, e todos repetem o trabalho ao aplicar o lote. Zonas pequenas não sentem.
- **Sugestão:** aplicar às views o mesmo remendo por conjunto alterado que a zona padrão já usa.

### 07-03 — A coleta de `/metrics` cresce com o quadrado das zonas que aguardam o DS

- **Severidade:** baixa · **Categoria:** CPU
- **Confiança:** provado por execução
- **Onde:** `internal/server/signer.go:883` (`Stats`), `internal/server/waits.go:419` (`leftAt`)
- **Spec/decisão:** specs/014 (métricas); specs/000 RNF-01 e RNF-02
- **Situação:** novo
- **Problema:** para cada zona com DS ainda não confirmado, `leftAt` copia e ordena de novo a lista de todas as zonas.
  Esse é o estado de toda zona entre ativar o DNSSEC e o administrador confirmar o DS. `count` e `tend` também cruzam
  todas as zonas a cada 5 s, com custo bem menor.
- **Evidência:** duração de `Signer.Stats`:

  | Zonas | DS não confirmado | DS confirmado |
  |---|---|---|
  | 100 | 6,0 ms | 0,14 ms |
  | 500 | 161 ms | 0,37 ms |
  | 1.000 | 692 ms | 0,73 ms |
  | 2.000 | 3,35 s | 1,6 ms |

  No binário real, com 500 zonas, `/metrics` levou de 157 a 187 ms. Sob 10,5 mil consultas/s, com uma coleta por
  segundo, o p99 visto pelo cliente foi de 0,06 para 17,7 ms com `GOMAXPROCS=1`, e de 0,07 para 0,10 ms com 3.
- **Impacto:** o produto usa no mínimo 3 lugares de execução por padrão, então o caso de 17,7 ms exige fixar
  `GOMAXPROCS=1`. Com uma coleta a cada 15 s, são cerca de 1% de um núcleo desta máquina. Não medi com cota real de
  1 vCPU. Acima da escala-alvo, a coleta passa de segundos.
- **Sugestão:** ler a lista de zonas uma vez por coleta e reaproveitá-la em todas as zonas.

### 07-04 — A limpeza diária roda em uma só transação e bloqueia leituras e edições

- **Severidade:** baixa · **Categoria:** CPU
- **Confiança:** provado por execução
- **Onde:** `internal/store/retention.go:141` (`purgeDatabase`), etapa 6, com uma consulta por lote
  (`inspectBatchChanges`)
- **Spec/decisão:** specs/004 (limpeza diária); metas de API de docs/performance.md
- **Situação:** novo
- **Problema:** a rotina lê todos os lotes guardados e faz uma ou mais consultas por lote com mais de 7 dias, tudo na
  mesma transação. Com até 3 processadores há uma só vaga no banco, e as leituras da API também esperam.
  `EXPLAIN QUERY PLAN` mostra ainda varredura completa de `rrset` (marcas de exclusão), `dropped_rrset` e `batch`.
- **Evidência:** 60 dias de histórico, `GOMAXPROCS=3`, nada a apagar:

  | Lotes guardados | Limpeza | Pior leitura simultânea | Pior edição simultânea |
  |---|---|---|---|
  | 10 mil | 61 ms | 71 ms | 67 ms |
  | 40 mil | 188 a 204 ms | 213 ms | 213 ms |

- **Impacto:** uma pausa por dia, proporcional ao histórico. Consultas DNS não esperam, pois não usam o banco. Em 40
  mil lotes a leitura passa da meta de 100 ms por um instante. Uma vCPU lenta deve ampliar o tempo; não medi.
- **Sugestão:** dividir a limpeza em transações curtas, com descanso entre elas.

### 07-05 — A escolha da view percorre todas as redes a cada consulta

- **Severidade:** baixa · **Categoria:** CPU
- **Confiança:** provado por execução
- **Onde:** `internal/store/views.go:191` (`ViewRule.Match`), chamada em `internal/server/respond.go:839`
- **Spec/decisão:** specs/017 RNF-01. A spec fixa 5 views, mas não diz com quantas redes a meta vale.
- **Situação:** novo quanto ao custo no limite; `ESTADO.md` registra só `0 allocs/op`
- **Problema:** a busca é linear em redes × views. O produto aceita 1.000 redes por view e 32 views por zona.
- **Evidência:** origem que não casa com nenhuma rede:

  | Views × redes | Custo por consulta |
  |---|---|
  | 5 × 4 | 68 ns |
  | 5 × 100 | 1,3 µs |
  | 5 × 1.000 | 12,5 µs |
  | 32 × 1.000 | 79,7 µs |

- **Impacto:** nulo em uso comum. No limite, 10 mil consultas/s gastam 80% de um núcleo desta máquina só nessa etapa.
- **Sugestão:** compilar as redes em estrutura de busca por prefixo ao carregar a view, ou registrar na spec o número
  de redes coberto pela meta (este último depende do usuário).

### 07-06 — Mais processadores não aumentam a vazão DNS

- **Severidade:** informativa · **Categoria:** CPU
- **Confiança:** medido em macOS; a causa é suspeita
- **Onde:** `internal/server/listen.go` (um soquete UDP por família, com vários leitores)
- **Spec/decisão:** specs/000 RNF-02, cumprida com folga
- **Situação:** novo
- **Problema:** todos os leitores disputam o mesmo soquete, sem `SO_REUSEPORT`.
- **Evidência:** gerador na mesma máquina, 8 s por rodada: 88 mil consultas/s com `GOMAXPROCS=1`, 60 mil com 3 e 62 mil
  com 8. O processo gastou 8,7, 13,3 e 14,6 s de CPU. No perfil a 10 mil consultas/s, chamadas de sistema e
  espera de rede do Go dominam; montar a resposta ficou em cerca de 2%.
- **Impacto:** nenhum na carga-alvo. O escalonador e o loopback do macOS podem explicar parte do efeito.
- **Sugestão:** só medir em Linux se a meta de vazão subir. Não há ganho a buscar agora.

## Verificado sem problemas

- **Resposta DNS:** 390 ns e 1 alocação de 16 bytes na resposta típica; 1,3 µs para nome inexistente com DNSSEC.
- **Busca na zona:** 91 ns em zona de 50 mil registros.
- **Carga mista** (10,5 mil consultas/s com API): 100% das respostas em até 5 ms; API com p99 de 12,6 ms na leitura e
  23,2 ms na escrita. No perfil de contenção da rodada, a soma das esperas foi de 64 ms.
- **DNSSEC:** 17 µs por assinatura. Uma edição refaz só o necessário, e a renovação é espalhada.
- **Início:** 96 ms para carregar 50 mil registros em 500 zonas, sem contar a assinatura.
- **Ociosidade:** 0,02 s de CPU em 30 s com um servidor e 500 zonas.
- **Consultas SQL frequentes:** itens, histórico, auditoria e partes ausentes usam índice. O histórico por nome usa
  uma árvore temporária no `DISTINCT`; `GET history` ficou com p50 de 5,6 ms na carga mista.
- **Recuperação:** um servidor que perdeu 900 lotes já os tinha recebido na segunda leitura, cerca de 2 s após
  iniciar, com perto de 1 s de CPU.
- **Credenciais:** token usa SHA-256. O Argon2id roda um por vez, só no login. Por leitura, editar um registro não
  invalida o diretório de contas em memória.
- **Registro de acesso da API:** gravado em grupos, fora da requisição.
- **Backup:** cerca de 0,25 s para 50 mil registros; a pior leitura simultânea foi de 14 ms com 3 processadores.
- **Log de consultas:** 61 ns para enfileirar, sem espera; o excesso é descartado, como a spec prevê.

## Não verificado

- Linux, contêiner com cota de 1 vCPU e 256 MB, e rede com latência: Docker estava fora das regras desta análise.
- Edição em zona assinada de 50 mil registros com 32 views: o teste passou do tempo ao assinar a preparação.
- Custo da busca GeoIP com uma base real, e carga sustentada por DoT e DoH.
- Restauração de histórico em zona de 50 mil registros e recuperação com mais de 900 lotes.
- Custo da limpeza quando há muito a apagar.
- A situação "novo" vem de busca por termos em `ESTADO.md`, `CHANGELOG.md` e `docs/`, não de leitura integral.

## Fora do escopo

- A tabela de mensagens da spec 008 não descreve os campos `served`, `state` e `waiting` de `have` (ver 07-01).
