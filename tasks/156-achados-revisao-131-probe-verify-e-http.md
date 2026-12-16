---
id: "156"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-16
papel: revisor
fase: F2
spec: specs/000-visao-geral.md
depende-de: []
arquivos: [test/load/, test/roles/, scripts/check-load.sh]
---

# Estabilizar sonda de referência e fechar achados da revisão da 131

Achados da revisão independente da tarefa 131 (`29868e8`), antes de rodar `make check-full` de fechamento da F2. Nenhum defeito no produto.

## O que fazer

1. **Média (`test/load/probe.go` e `scripts/check-load.sh`):** estabilizar `probe.RefUnitUS` contra variância de ~3× em CPUs heterogêneas (P-core vs E-core / DVFS) quando `runProbe` dorme >99% do tempo entre amostras curtas (observado `35.5 µs` a `105.0 µs` na mesma máquina ociosa). Usar medição contínua/aquecida (ex.: manter carga contínua curta ou aquecimento estável antes da mediana, ou ajustar o trabalho de `runUnit` e os limiares de ratio com margem real) de modo que:
   - em 3 rodadas seguidas de `make load`, `ref_unit` seja estável e todas passem sem falso positivo;
   - uma regressão plantada de ~2× em `Responder.Respond` continue reprovando em `make load`!
2. **Baixa (`test/load/bench.go`):** em `verifyTXTLive`, comparar o valor TXT recém-gravado (`verifyVal`) na resposta DNS (não apenas `NOERROR && hasRRSIG`), e exigir em `evalResult` que `APIWriteVerified > 0` quando há gravações.
3. **Baixa (`test/roles/matrix.go`):** em `checkPublished` e `checkTransport` (`directHTTP` e `proxyHTTP`), verificar recusa (`403 insecure_connection`) também para requisição autenticada (`GET /me`) com cookie de sessão e com `Authorization: Bearer <token>` sobre HTTP não criptografado (conforme `specs/003`), não apenas `POST /session`.

## Critérios de aceite

- [ ] `make roles` e `make load` passam com `ref_unit` estável e zero falsos positivos (confirmado em 2+ rodadas seguidas), e regressão de 2× em `Responder.Respond` segue reprovando.
- [ ] `verifyTXTLive` falha se o TXT retornado não bater com o gravado e `evalResult` falha se `APIWriteVerified == 0`.
- [ ] `test/roles` verifica recusa em HTTP sem criptografia para login, sessão e token.
- [ ] `make check` passa inteiro.
- [ ] Definition of Done (specs/002) atendida
