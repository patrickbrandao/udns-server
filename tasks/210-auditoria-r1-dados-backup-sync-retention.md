---
id: "210"
status: em-andamento
responsavel: agy/dados-210
reservada-em: 2026-12-18
papel: dados
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - internal/backup/
  - internal/sync/
  - internal/store/
  - docs/storage.md
---

# Auditoria Pós-F7 (Rodada 1 — `dados`): restore de views por zona, S3 UTF-8, `PeerConfirmed`, limpeza de `.tmp` e memória de snapshot

## Contexto

Correção de todos os achados da Rodada 1 da Auditoria Pós-F7 (`D-0052`) pertencentes ao papel `dados`.

## O que fazer

1. **[Alta — 1B #4] `backup restore --zone` preservando views nomeadas e seus overrides (`internal/backup/restore.go`, `restore_test.go`):**
   - `RestoreZone` (`internal/backup/restore.go:241, 273, 287-305`) filtrava apenas `View == ""`, descartando silenciosamente views nomeadas (`KindZone{Zone, View}` com `View != ""`) e seus overrides (`KindRRset{Zone, View, ...}`) ao restaurar uma zona individualmente!
   - Atualizar `extractZoneFromChunks` e `RestoreZone` (tanto para zona ausente/excluída quanto para diff em zona existente!) para extrair e restaurar a zona padrão **e todas as suas views nomeadas e RRsets de view**:
     - Em zona ausente/excluída: recriar a zona padrão primeiro, em seguida criar todas as views nomeadas do backup e todos os RRsets padrão e de views (respeitando o limite de lote `1000` itens / `1 MiB` em lotes sequenciais quando necessário, com `SourceCLI`).
     - Em zona existente: reconciliar (criar/atualizar/excluir) a zona padrão, suas views nomeadas e todos os RRsets padrão e de views (excluindo views extras que não existam no backup e atualizando/criando views e overrides do backup).
   - Adicionar testes abrangentes em `internal/backup/restore_test.go` cobrindo restauração `--zone` de zona com múltiplas views + overrides (tanto após exclusão quanto sobre zona existente com views divergentes/extras).

2. **[Média — 1C #1b] Truncamento UTF-8 e sanitização de controle em `sanitizeS3Body` (`internal/backup/s3.go:499-505`):**
   - Substituir o corte por índice de byte `s = s[:256] + "..."` por truncamento seguro de runas UTF-8 (recuando até `utf8.RuneStart` para nunca emitir UTF-8 inválido) e substituir quaisquer caracteres de controle C0/C1/DEL e caracteres bidi invisíveis (não apenas `\r` e `\n`) por espaço/remoção segura.
   - Adicionar teste unitário em `internal/backup/s3_test.go` com strings UTF-8 multi-byte atravessando o limite 256 e caracteres de controle/bidi, comprovando `utf8.ValidString(out) == true`.

3. **[Média — 1A #2a] Expor `PeerConfirmed()` real em `internal/sync/engine.go`:**
   - Expor `func (e *Engine) PeerConfirmed() map[store.ServerID]map[store.ServerID]uint64` (sob `e.mu.Lock()`, clonando os mapas `p.peerHave`) para TODOS os pares conectados (independentemente de `p.peerState` ser `synchronized`, `partial` ou `delayed`, desde que `p.peerID != 0` e haja conexão ativa e `p.peerHave` já recebido!).
   - Isso elimina a janela TOCTOU de `cmd/udns-server/f4.go` (que sintetizava a partir de `st.Received()`) e evita bloquear a retenção em grupos de 3+ nós quando 1 nó está caído (`partial`).
   - Adicionar teste unitário em `internal/sync/` cobrindo par conectado em `synchronized`, par conectado em `partial` e par desconectado/sem `have`, validando que `PeerConfirmed()` retorna cópia segura do `peerHave` real.

4. **[Média — 1A #4] Limpeza de 24 h para temporários `.*.tmp.*` em `acme/` e `backups/` (`internal/store/retention.go:701-743`):**
   - Estender `Store.purgeFiles` para também varrer os subdiretórios `acme/` e `backups/` dentro de `s.dir` (sem seguir links simbólicos, verificando `os.Lstat`!), removendo arquivos regulares temporários órfãos (`strings.HasSuffix(name, ".tmp")` OU `strings.HasPrefix(name, ".") && strings.Contains(name, ".tmp.")`) mais antigos que `DefaultRetentionTemp` (24 h) conforme `specs/004:67`, sem jamais tocar certificados/contas/backups reais nem arquivos mais jovens que 24 h.
   - Adicionar teste unitário em `internal/store/retention_test.go` cobrindo arquivos `.account.json.tmp.abcdef0123456789` em `acme/` e `.udns-backup.tmp.abcdef0123456789` em `backups/` (velhos > 24 h removidos; recentes < 24 h, arquivos reais e symlinks preservados!).

5. **[Média — 1A #5] Reduzir pressão de memória e teto rígido de chunks no recebimento de snapshot (`internal/sync/types.go`, `internal/sync/peer.go`, `internal/store/snapshot.go`):**
   - Em `internal/sync/types.go`: aumentar `maxSnapshotChunks` de `256` para `1024` (mantendo `maxSnapshotBytes` seguro contra DoS, ex. `128 << 20`, de modo que snapshots com muitos chunks pequenos não travem o nó em `waiting`).
   - Em `internal/sync/peer.go` e `internal/store/snapshot.go`: evitar manter simultaneamente em RAM cópias duplicadas de buffers brutos de rede e chunks decodificados (liberar/zerar payloads crus logo após decodificar e soltar referências intermediárias ao finalizar fases em `ImportSnapshot`). Conferir testes em `internal/sync/` e `internal/store/`.

6. **[Média — 1D D-05a e Baixa — 1D D-09c] Documentação `docs/storage.md` e comentários PT em `internal/store/`:**
   - Atualizar `docs/storage.md:7-8, 17, 206-207`: remover afirmações obsoletas ("DNS UPDATE and MCP come in later versions", "the synchronization, which does not exist yet"), atualizar a lista de comandos que usam `udns.sock` e mencionar views.
   - Traduzir para inglês os comentários internos com títulos de specs em português em `internal/store/apply.go:1076`, `batch.go:220`, `edit.go:72`, `retention.go:18` e `migrations/0001_server.sql:9`.

## Critérios de aceite

- [ ] Todos os 6 itens acima implementados com testes unitários dedicados.
- [ ] Cobertura Linux `-race`: `internal/store >= 90%`, `internal/sync >= 90%`, `internal/backup >= 85%`.
- [ ] `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
