---
id: "162"
status: em-andamento
responsavel: agy/dados-162-v2
reservada-em: 2026-12-16
papel: dados
fase: F3
spec: specs/008-sincronizacao.md
depende-de: []
arquivos:
  - internal/sync/
---

# Motor de sincronização multi-master (TLS 1.3, prova do segredo e conciliação)

## O que fazer

Implementar o pacote `internal/sync/` cumprindo integralmente `specs/008-sincronizacao.md`, `D-0011`, `D-0012` e as notas da F3 em `tasks/ESTADO.md`:

1. **Transporte e autenticação (`D-0011`, `D-0012`):**
   - Escuta e conexão TCP com TLS 1.3 obrigatório (`MinVersion: tls.VersionTLS13`, porta padrão `2054`), usando certificado próprio gerado em memória/local pelo servidor (`InsecureSkipVerify: true` no TLS porque a confiança vem do segredo do grupo).
   - Após o handshake, cada lado envia `auth` com HMAC-SHA-256 calculado com o segredo do grupo sobre o material exportado da sessão TLS (`ExportKeyingMaterial` com rótulo próprio) + papel (`client` ou `server`). Nenhum dado é aceito antes da verificação mútua em tempo constante (`hmac.Equal`).
   - Suporte à troca de segredo sem parada: aceita `sync.group_secret` e `sync.group_secret_previous` na verificação recebida; ao discar, autentica com o segredo atual e, se recusado quando há anterior, pode tentar/aceitar transição sem queda > 5 s (`specs/008:44-50`, `specs/008:153`).
2. **Protocolo e framing (`specs/008:126-141`):**
   - Mensagens JSON UTF-8 precedidas por tamanho big-endian de 4 bytes, limite estrito de 4 MB (`hello`, `auth`, `have`, `batch`, `snapshot`, `ping`, `error`).
   - Negociação de versão de protocolo no `hello`: fala versão atual e minor anterior; sem versão em comum, envia `error` claro e fecha.
   - Verificação de `group_id`: recusa servidor de outro grupo; se este servidor está em espera (sem `group_id`), adota o `group_id` do peer autenticado e executa a primeira cópia.
   - Auto-registro na lista sincronizada `KindServer` com os endereços configurados; descoberta automática de todos os peers da lista; desempate de conexões simultâneas (permanece a aberta pelo servidor de menor `ServerID`); recusa imediata de servidor removido da lista `KindServer`.
   - `ping` a cada 5 s, queda após 15 s sem resposta; reconexão com backoff de 1 s dobrando até 30 s com jitter aleatório.
3. **Troca de lotes, reenvio de segredos e cópia completa (`specs/008:52-95`):**
   - Ao conectar, troca `have` (resumo de maiores sequências por origem + lista de lotes com parte sigilosa ausente).
   - Envia lotes faltantes por origem em ordem (inclusive de terceiros); aplica em blocos (`ApplyBatches`) quando em recuperação; envia lote novo imediatamente a todos conectados via `store.Subscribe()`; confirma gravação com `have` atualizado.
   - Pedido de parte sigilosa ausente atendido **no máximo uma vez por lote e por conexão** (evita laço de reenvio).
   - Quando os lotes necessários já foram apagados (ou na primeira cópia de servidor novo), envia cópia completa em mensagens `snapshot` (início/meio/fim) via `ExportSnapshot`/`ImportSnapshot`.
   - Trata `Result.Ahead` / `ErrTooFarAhead` (adia, tenta novamente e gera aviso), lote inválido (mantém resumo parado na origem com aviso ao operador) e `ErrDuplicateServerID` (gera alarme próprio e fecha/avisa).
   - Fila de saída limitada por conexão: se encher (servidor lento/travado), encerra a conexão sem atrasar gravações locais nem outros peers.
4. **Estados, `server.Group`, `api.SyncProvider` e métricas:**
   - Calcula estado do servidor (`waiting`, `synchronized`, `delayed`, `partial`, `isolated` — conforme `openapi.yaml` / `api.SyncDelayed`), `peers_total`, `peers_connected`, `pending_batches`, `lag_ms`, `last_confirmed_at` e avisos por peer e globais (`clock_skew`, `incompatible_version`, `duplicate_identity`).
   - Implementa `server.Group` (`Received(ago)` e `Served(zone, key)`) e expõe snapshot de estado/peers compatível com `api.SyncProvider` e métricas Prometheus (`internal/metrics`).
   - Callback `onFirstCopyDone` acionado somente quando a primeira cópia inteira está gravada e em memória.
5. **Testes e cobertura:**
   - Cobertura >= 90% em Linux (`scripts/check-coverage.sh`), testes com `-race`: grupo de 3 e 5 servidores em memória/loopback, latência simulada, partições, quedas, peer lento/travado (sem impacto em gravação local), rotação de segredo, snapshot completo, segredo errado, HMAC repetido de outra sessão, MITM com cert próprio, versão de protocolo incompatível, servidor removido e identidade duplicada.

## Achados obrigatórios da revisão independente (1ª tentativa `cfdefff`, revertida)

A 1ª tentativa (`cfdefff`) foi revertida conforme `specs/002` após reprovação na revisão independente (`Gemini 4 Carbon`) e falha reproduzível (`3/10` sob `-race`) em `TestRemovedServerDisconnectedAndRefused` bloqueando o `pre-push` no `main`. Você pode reaproveitar a base de `cfdefff` (`git show` / `git cherry-pick -n cfdefff`) e **corrigir integralmente todos os 8 achados abaixo**:

1. **[Alto] Servidor removido conecta, zera backoff (`attempt = 0`) e causa falha intermitente em `TestRemovedServerDisconnectedAndRefused` (`peer.go:921-1042`, `engine.go:716-720,736-739,1744-1776`, `sync_test.go:785-827`):**
   - Não enviar `localHello` simetricamente antes de validar `peerHello`/`isPeerRemoved` (ex.: outbound envia `hello` e aguarda inbound ler/validar `peerHello` e `isPeerRemoved` antes de responder `localHello`, ou rejeitar antes de `attachConn`).
   - Em `runDialLoop`, tratar `errCodeServerRemoved` sem resetar `attempt = 0` (manter backoff exponencial).
   - Quando `attachConn` recusar por `p.removed`, responder `errCodeServerRemoved` (e não `errCodeDuplicateConnection`).
   - Provar estabilidade com `go test -race -count=20 -run TestRemovedServerDisconnectedAndRefused ./internal/sync/...` passando `20/20`.
2. **[Alto] `pushNeeded` em laço infinito de CPU em erro de marshal/frame e envio prematuro antes do primeiro `have` (`peer.go:682-763`):**
   - Em erro de `store.MarshalWireBatch(b)` ou `encodeFrame(msgTypeBatch, raw)`, encerrar a conexão/retornar `false` (não dar `break` apenas no laço interno sem avançar `after`).
   - Guardar flag `hasPeerHave` no `peerConn`: não enviar lotes nem snapshot em `pushNeeded()` antes de receber o primeiro `have` do peer.
3. **[Alto] Erro em `sendSnapshot` encerra `syncLoop` deixando conexão zumbi aberta (`peer.go:668-680,800-833`):**
   - Se `ExportSnapshot`, `MarshalWireSnapshot` ou `encodeFrame` falhar em `sendSnapshot`, chamar `c.close()` antes de retornar `false`.
4. **[Médio] `Engine.Stop` bloqueia até `HandshakeTimeout` (10 s) em handshakes em andamento (`engine.go:291-335`, `peer.go:837-1043`):**
   - Usar `stop := context.AfterFunc(ctx, func() { _ = rawConn.Close() }); defer stop()` durante `handshake` para desbloquear leituras imediatamente no cancelamento de `Stop`. Adicionar teste provando `Stop` rápido com peer mudo no handshake.
5. **[Médio] `e.invalidOrigins` nunca exposto e avisos presos (`engine.go:116,775,1421,1474-1476,1508-1533,1554-1561`):**
   - Expor origens paradas por lote inválido em `Status().Warnings` / `Peers()` (conforme `tasks/ESTADO.md`) e testar em `TestInvalidBatchHaltsOriginOnly` também que um lote válido posterior da mesma `badOrigin` permanece bloqueado/exposto ao operador.
   - Limpar `WarningIncompatibleVersion` de `e.globalWarnings` quando nenhum peer ativo tiver incompatibilidade (ou ao reconectar com versão compatível), e limpar `WarningClockSkew` também de `p.warnings` quando resolvido em `retryDeferredBatches`.
6. **[Médio] `Received(ago)` e `Served(zone, key)` ignoram seeds configurados ainda não resolvidos (`engine.go:451-519`):**
   - Em `Received` e `Served`, retornar `false` se `e.unresolvedSeedCountLocked() > 0` mesmo quando `len(others) >= 1`, evitando transições/remoções prematuras de chaves DNSSEC. Adicionar teste específico.
   - Não avançar `p.caughtUpAt` em `ping` (`touchPeerServed`) quando não houver confirmação de resumo `have`.
7. **[Médio] Mutante sobrevivente em `TestMissingPrivateResendOncePerConnection` e lacunas em `resentPrivate`/`MissingPrivate`/`delayedConn` (`peer.go:770-783`, `engine.go:1169`, `sync_test.go:602-763`, `helpers_test.go:401-504`):**
   - Só marcar `c.resentPrivate[ver] = true` quando o servidor **efetivamente tiver** e enfileirar a parte privada (`BatchWithPrivate` com sucesso), ignorando o pedido quando ausente (`specs/008:82`), e aplicar teto de memória em `resentPrivate` por conexão.
   - Testar de forma caixa-preta em `TestMissingPrivateResendOncePerConnection`: enviar múltiplos `have{MissingPrivate: [ver]}` na mesma conexão a um servidor que **possui** a parte privada e provar que apenas **1** quadro `batch` é enviado (matando a mutação `if false { continue }` em `peer.go:776`).
   - Paginar/rotacionar o cursor em `buildHave` (`MissingPrivate`) para não ficar preso eternamente nos primeiros 256 segredos ausentes.
   - Aplicar atraso simétrico em `delayedConn` (leitura/aceitação e discagem) e verificar a meta de 1 s em `TestFiveNodeMeshWithSimulatedLatency`.
8. **[Médio] Endereço seed não mapeado ao perder desempate e janela TOCTOU de `SetSecrets` em `attachConn` (`engine.go:726-783`, `engine.go:534-556`):**
   - Ao perder o desempate em `attachConn` (`pc.initiator >= p.conn.initiator`), ainda registrar `e.addrToPeer[pc.dialedAddr] = pc.peerID` quando `pc.dialedAddr != ""`, para evitar que `unresolvedSeedCountLocked()` fique `>= 1` (travando `StatePartial` e rediscando a cada 1 s) se o endereço seed diferir de `hello.Addresses`.
   - Dentro de `attachConn` (sob `e.mu`), revalidar `e.secrets.acceptsDigest(pc.secretHash)` para fechar a janela TOCTOU entre `verifyAuth` e `attachConn` caso `SetSecrets(new, nil)` tenha revogado o segredo antigo nesse intervalo.
9. **[Baixo] Endurecimento defensivo e cobertura adicional:**
   - Recusar `current` vazio em `SetSecrets`;
   - Limitar número/bytes acumulados em `snapChunks` em `readLoop` (rejeitar stream sem `End` acima do teto);
   - Executar `pc.closeWithError` sem bloquear `subscribeLoop`/`applyLoop` em `refreshServerList`;
   - Em `handleMessage`, ignorar/recusar `msgTypeBatch` enquanto `!FirstCopyDone()`;
   - Em `onSnapshotImported`, chamar `refreshStoreState` **antes** de `completeFirstCopy()` para que `Status()`/`Peers()` já estejam atualizados no instante do callback;
   - Limitar concorrência de handshakes pré-auth em `acceptLoop` e adicionar testes para disparo de `HandshakeTimeout` (slowloris pré-auth) e desconexão imediata de conexão **já ativa** autenticada com segredo revogado após `SetSecrets(new, nil)`.

## Critérios de aceite

- [ ] TLS 1.3 + HMAC-SHA-256 sobre material exportado da sessão TLS + papel; segredo errado, HMAC de outra sessão e MITM recusados.
- [ ] Troca de segredo (`group_secret` + `group_secret_previous`) funciona sem perda prolongada de conexão.
- [ ] Convergência completa após partições, quedas e snapshot; servidor lento não atrasa gravações locais.
- [ ] Implementa `server.Group` e fornece estado/peers/métricas para API e `/metrics`.
- [ ] `make check` passa por inteiro (`internal/sync >= 90%` em Linux) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
