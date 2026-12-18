---
id: "207"
status: em-andamento
responsavel: agy/dns-207
reservada-em: 2026-12-18
papel: dns
fase: F6
spec: specs/017-views-e-geoip.md
depende-de: ["201"]
arquivos:
  - internal/server/
---

# Fechar lacunas de mutação e polimentos da revisão 201 em `internal/server/`

## Contexto

Achados médios de cobertura de mutação (`(f)`, `(g)`, `(i)`, `(j)`, `(k)`) e polimentos baixos (#6, #7) registrados na revisão independente aprovada da tarefa 201 (`ea4524e`).

## O que fazer

1. **Matar todas as 5 mutações sobreviventes da revisão 201 em `internal/server/views_test.go` e `internal/server/dot_doh_test.go`:**
   - **(f) `allViewsSignWith` (`internal/server/waits.go:103-114`):** testar cenário onde a zona padrão já está assinada com a nova chave em `EnableDNSSEC` e/ou `RollDNSSECKey`, mas uma view nomeada ainda está pendente (`apart`/`withheld`/`NotSigned`), comprovando que o DS permanece oculto (`StepWaitZone`, `Until.IsZero()`), `ConfirmDS` retorna `*WaitError`, e `FinishDNSSEC` em `StepWaitDS` não conclui antes de TODAS as views estarem assinadas com a nova chave!
   - **(k) `Signer.report()` expirando somente views nomeadas (`internal/server/views_test.go:982-996`, `signer.go:711-718`):** corrigir o teste de expiração em `views_test.go` para que a zona padrão seja genuinamente renovada (com assinaturas frescas) enquanto APENAS a view nomeada expira, matando qualquer mutação que pule `k.View != ""` em `Signer.report()`!
   - **(i) `DoT UPDATE` isolado de flood UDP (`internal/server/listen.go:609`, `dot_doh_test.go`):** testar `DNS UPDATE` via DoT com inundação UDP simultânea do mesmo IP, garantindo que `workUpdates` usa `l.dotLimiter` e NÃO `l.limiter`!
   - **(g) `waitsOf` com `RememberedTTL` maior em view nomeada (`internal/server/waits.go:124-129`, `views_test.go`):** testar `Signer.Status` / `waitsOf` quando uma view nomeada possui `RememberedTTL` maior que a zona padrão durante `StepPublishDS` / `StepReplaceDS`, provando que o tempo de espera reflete o TTL lembrado da view!
   - **(j) `rule.Zone == nil` (`internal/server/respond.go:483-486`, `views_test.go`):** testar via um `ViewSource` customizado retornando `ViewRule{Name: "broken", ..., Zone: nil}` que `Responder` retorna `SERVFAIL` sem panic preservando `Reply.View == "broken"` e `Reply.Zone == defZone`!

2. **Fechar os 2 polimentos baixos da revisão 201:**
   - **#6 (`internal/server/waits.go:416, 418, 447`):** aplicar `defaultZoneKey(z.Key)` em `leftAt` e `leftOfDSAt` (alinhando com `isShown` e `markShown`), com teste chamando `Signer.Status` para uma view nomeada.
   - **#7 (`internal/server/signer.go:249-256, 766-806`):** exercitar `findServed`/`eachServed` com `ZoneStore` sem `ViewSource` e `zoneLogFields` com falha de assinatura em view nomeada.

## Critérios de aceite

- [ ] Todas as 5 mutações `(f)`, `(g)`, `(i)`, `(j)` e `(k)` são comprovadamente mortas pelos testes em `internal/server/`.
- [ ] Polimentos baixos #6 e #7 corrigidos e cobertos.
- [ ] `internal/server` cobertura `>= 95%` em Linux `-race`, `golangci-lint` 0 issues nas 3 plataformas, `make check` aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
