# 232 — Auditoria R5 (dados): limite pré-autenticação em `msgAuth`, S3 `ListObjectsV2`, `recordIncompatibleVersion` e `Logger.ReadQueriesContext`

- **Papel:** `dados`
- **Status:** `em andamento`
- **Depende de:** nenhuma
- **Arquivos:**
  - `internal/sync/protocol.go`
  - `internal/sync/peer.go`
  - `internal/sync/engine.go`
  - `internal/sync/sync_test.go`
  - `internal/backup/s3.go`
  - `internal/backup/s3_test.go`
  - `internal/log/query.go`
  - `internal/log/query_debug_test.go`

## Contexto

Achados da Rodada 5 de auditoria pós-F7 (`D-0052`) sobre `v0.3.4` (`9198946`):

1. **[ALTO — 5C #1] DoS por alocação pré-autenticação no `handshake` de sincronização (`internal/sync/peer.go`, `internal/sync/protocol.go`):**
   Antes de verificar `group_secret` (`e.secrets.verifyAuth`), o servidor lê `msgAuth` usando `readFrame(tlsConn)`, que aceita quadros de até `store.MaxWireMessageSize` (`4 MiB`) e aloca `make([]byte, size)` imediatamente. Com até `maxConns = 64` handshakes concorrentes, um atacante sem conhecimento do `group_secret` pode forçar ~256 MiB+ de alocação em heap (ou ~448 MiB com unmarshal JSON), levando um contêiner de 256 MB a OOM.
2. **[BAIXO — 5C #4] `ListObjectsV2` em `internal/backup/s3.go`:**
   - Lê até `16 MiB + 1` mesmo quando `resp.StatusCode != http.StatusOK`, em vez de verificar o status antes e encaminhar erros para `s3StatusError(resp)` (limitado a `s3MaxErrorBodyBytes = 64 KiB`).
   - Quando `parsed.IsTruncated && parsed.NextContinuationToken == ""`, encerra o loop silenciosamente retornando lista parcial sem erro.
3. **[BAIXO — 5A B-2] `recordIncompatibleVersion` em `internal/sync/engine.go`:**
   Chama `ensurePeerLocked(peerID)` para qualquer `ServerID` válido recebido após `group_secret`, podendo criar entradas em `e.peers` para servidores não registrados no grupo.
4. **[BAIXO — 5B B-01 / 5C #3] `(*Logger).ReadQueriesContext` em `internal/log/query.go`:**
   `ReadQueryLogContext` já existe no pacote `log`, mas `*Logger` só expõe `ReadQueries(filter)` sem `context.Context`, impedindo a API HTTP de propagar `r.Context()`.

## O que fazer

1. **Limite pré-autenticação de quadro `msgAuth` (`internal/sync/protocol.go`, `internal/sync/peer.go`):**
   - Adicionar `readFrameMax(r io.Reader, maxSize uint32) ([]byte, error)` em `internal/sync/protocol.go` (fazendo `readFrame` delegar para `readFrameMax(r, store.MaxWireMessageSize)`).
   - Definir `const maxAuthFrameSize = 4096` (4 KiB — um `msgAuth` legítimo tem ~200 bytes; 64 conexões pré-auth ficam limitadas a 256 KiB totais).
   - No `handshake` do servidor (e na leitura de `msgAuth` / resposta de auth antes de autenticar o peer), usar `readFrameMax(tlsConn, maxAuthFrameSize)` **antes** de `verifyAuth`, rejeitando qualquer quadro maior que `maxAuthFrameSize` antes de alocar `make([]byte, size)`.
   - Adicionar teste em `internal/sync/sync_test.go` (ou `peer_test.go`) enviando um cabeçalho de quadro com tamanho `maxAuthFrameSize + 1` e `store.MaxWireMessageSize` para o listener TLS de sync sem autenticar, comprovando que a conexão é recusada/encerrada imediatamente sem aceitar nem alocar o payload gigante, e que handshakes válidos continuam passando normalmente.
2. **Endurecimento de `ListObjectsV2` (`internal/backup/s3.go`):**
   - Checar `if resp.StatusCode != http.StatusOK { return nil, s3StatusError(resp) }` **antes** de ler o corpo de até `s3MaxListBodyBytes` (`16 MiB`).
   - Se `parsed.IsTruncated && parsed.NextContinuationToken == ""`, retornar erro explícito em vez de `out, nil`.
   - Adicionar testes em `internal/backup/s3_test.go` cobrindo resposta não-200 com corpo grande (tratada por `s3StatusError` dentro do limite de `64 KiB`) e resposta com `IsTruncated=true` e `NextContinuationToken` vazio retornando erro.
3. **Limitação de `recordIncompatibleVersion` (`internal/sync/engine.go`):**
   - Não chamar `ensurePeerLocked(peerID)` para `ServerID` ainda ausente em `e.peers`. Se `p, ok := e.peers[peerID]; ok`, atualizar o registro existente; caso contrário, registrar a incompatibilidade em `e.incompatAddrs` (respeitando `maxIncompatAddrs = 100`) com chave por `remoteAddr` (ou fallback limitado se `remoteAddr == ""`), mantendo `HasIncompatiblePeers()` e métricas funcionando sem crescimento ilimitado de `e.peers`.
   - Adicionar teste em `internal/sync/sync_test.go` comprovando que múltiplos `ServerID` desconhecidos com versão incompatível não criam entradas em `e.peers`, continuam sinalizando peer incompatível e respeitam o teto de `maxIncompatAddrs`.
4. **`(*Logger).ReadQueriesContext` (`internal/log/query.go`):**
   - Adicionar `func (l *Logger) ReadQueriesContext(ctx context.Context, filter QueryFilter) (QueryPage, error)` chamando `l.QueryLogDir()` e `ReadQueryLogContext(ctx, dir, filter)`.
   - Fazer `func (l *Logger) ReadQueries(filter QueryFilter)` delegar para `l.ReadQueriesContext(context.Background(), filter)`.
   - Adicionar teste em `internal/log/query_debug_test.go` cobrindo sucesso, `ErrQueryLogUnavailable` e cancelamento de `ctx` via `l.ReadQueriesContext`.

## Critérios de aceite

- Todos os testes dos pacotes afetados passando com `-race`.
- `make check` completo passando antes do push.
- Remover este arquivo de tarefa no commit da entrega.
