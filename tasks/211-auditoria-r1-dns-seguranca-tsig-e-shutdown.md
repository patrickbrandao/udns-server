---
id: "211"
status: em-andamento
responsavel: agy/dns-211
reservada-em: 2026-12-18
papel: dns
fase: pos-F7
spec: specs/decisions/0052-ciclo-de-auditoria.md
depende-de: []
arquivos:
  - internal/server/
---

# Auditoria Pós-F7 (Rodada 1 — `dns`): eventos de segurança TSIG/DNS UPDATE em `log.TypeSecurity` e guarda `nil` em `Signer.Shutdown`

## Contexto

Correção de todos os achados da Rodada 1 da Auditoria Pós-F7 (`D-0052`) pertencentes ao papel `dns`.

## O que fazer

1. **[Média — 1B #5] Registrar eventos de TSIG e DNS UPDATE na fila de segurança (`log.TypeSecurity`, `specs/014:26`):**
   - `specs/014:26` exige: *"Fila de segurança: login, permissões, TSIG, sincronização recusada e auditoria."*
   - Em `internal/server/respond.go` e `internal/server/update.go`, registrar na fila dedicada `log.TypeSecurity` via `r.log.Log(log.TypeSecurity, ...)`:
     - Falhas de verificação TSIG (`BADKEY`, `BADSIG`, `BADTIME`, replay detectado em `verifyTSIG`): nível `Warning`, incluindo `source` (`q.Source`), `transport` (`q.Transport.String()`), `key` (nome da chave TSIG somente — **NUNCA MAC nem segredo!**), `error` (nome do erro TSIG / `"replay"`).
     - DNS UPDATE recusado por segurança/permissão (UPDATE sem TSIG, chave desconhecida/expirada/sem acesso à zona, violação de escopo `acme_only` tentando alterar nome/tipo fora de `_acme-challenge TXT`, ou `REFUSED`/`NOTAUTH`): nível `Warning`, incluindo `source`, `transport`, `zone`, `key` (se houver) e `rcode`/`reason`.
     - DNS UPDATE aplicado com sucesso: nível `Info`, incluindo `source`, `transport`, `zone`, `key` (nome da chave TSIG) e `changes` (contagem) — sem vazar valores de registros sigilosos nem segredos TSIG!
   - **Atenção ao rate-limit / inundação de logs:** garantir que eventos de segurança não quebrem performance nem aloquem fora do caminho de TSIG/UPDATE (lembrando que `log.TypeSecurity` tem fila própria de 4096 entradas não bloqueante e protegida contra flood na fila geral; para ataques de `BADKEY`/`REFUSED` em massa, respeitar a robustez sem alocar sem limite).
   - Adicionar testes abrangentes em `internal/server/update_test.go` verificando:
     - emissão exata em `log.TypeSecurity` para `BADKEY`, `BADSIG`, `BADTIME`, replay, UPDATE sem TSIG, violação `acme_only`, chave expirada e UPDATE bem-sucedido;
     - ausência absoluta do segredo TSIG (cru e base64) e do MAC em todos os registros emitidos!

2. **[Baixa — 1C #5] Guarda `nil` em `Signer.Shutdown` (`internal/server/signer.go:196-197`):**
   - Proteger `Signer.Shutdown` para retornar imediatamente (`return nil` ou no-op seguro) caso `s == nil` ou `s.cancel == nil` (quando chamado sem `Start`), evitando panic por nil pointer dereference em caminhos de limpeza.
   - Adicionar teste unitário em `internal/server/signer_test.go` chamando `Shutdown` em um `Signer` não iniciado.

## Critérios de aceite

- [ ] Falhas TSIG e eventos de segurança de DNS UPDATE emitidos em `log.TypeSecurity` sem nenhum vazamento de MAC/segredo, cobertos por testes.
- [ ] `Signer.Shutdown` seguro antes de `Start` com teste unitário.
- [ ] `internal/server` cobertura `>= 95%` em Linux `-race`, `golangci-lint` 0 issues nas 3 plataformas, `make check` completo aprovado e tarefa removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
