---
id: "171"
status: em-andamento
responsavel: agy/revisor-171
reservada-em: 2026-12-16
papel: revisor
fase: F3
spec: specs/008-sincronizacao.md
depende-de: []
arquivos:
  - test/acme/
  - test/sync/
  - scripts/check-sync.sh
---

# Fechar achados da revisão 165 nos testes E2E `make sync` e `make acme`

## O que fazer

Corrigir todos os achados da revisão independente da tarefa 165 (`b6aad23`):

1. **[Médio] Verificação de limpeza de TXT em `test/acme/client.go:271,626-631`:**
   - Em `waitForDNSValue`, quando `!wantPresent && wantQuoted == ""`, exigir explicitamente `rc == dns.RCodeNXDomain || (rc == dns.RCodeNoError && len(vals) == 0)` (em vez de aceitar `NOERROR` com `!slices.Contains(vals, "")`).
   - Adicionar teste unitário em `test/acme/acme_test.go` garantindo que `waitForDNSValue(..., "", false, ...)` falha quando ainda existe TXT presente em `NOERROR` e passa quando o TXT some (`NXDOMAIN` ou `NOERROR` vazio).
2. **[Médio] MITM E2E em `test/sync/wire.go:336-345` usando `internal/sync.Engine` real como cliente vítima:**
   - Além do teste de MITM contra `ns1` real, provar também em `runMITMProof` (ou subetapa do cenário `security-d0012`) um `internal/sync.Engine` real conectando ao proxy MITM com certificado próprio contra `ns1` real, comprovando que ambos os lados do código de produto rejeitam o intermediário (`auth_failed` / `udns_sync_auth_failures_total` incrementado) e nenhuma sessão é estabelecida.
3. **[Baixo] Endurecimentos em `test/sync/` e `scripts/check-sync.sh`:**
   - Em `verifyExactConvergence` (`test/sync/scenarios.go`), comparar todas as chaves DNSSEC (`gotDS.Keys`, não apenas `Keys[0]`) e consultar `cname-race` via DNS confirmando o comportamento convergente nos nós.
   - No monitor de rotação (`test/sync/scenarios.go:854-855`), ignorar erro de cancelamento (`monCtx.Err() != nil`) no tick final ao chamar `stopMon()`.
   - Remover a variável `extra_env=""` não usada em `scripts/check-sync.sh:150`.

## Critérios de aceite

- [ ] `make sync` e `make acme` passam por inteiro com 0 sobras Docker.
- [ ] Teste unitário em `test/acme/` mata a mutação antiga de `waitForDNSValue`.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
