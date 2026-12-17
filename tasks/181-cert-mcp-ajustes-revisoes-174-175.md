---
id: "181"
status: em-andamento
responsavel: agy/api-181
reservada-em: 2026-12-17
papel: api
fase: F4
spec: specs/012-mcp.md
depende-de: []
arquivos:
  - internal/cert/
  - internal/mcp/
  - docs/mcp.md
---

# Fechar achados das revisões 174 (`internal/cert`) e 175 (`internal/mcp`)

## O que fazer

Corrigir todos os achados médios e baixos registrados nas revisões independentes das tarefas 174 (`a28c07d`) e 175 (`5eb7062`):

1. **`internal/mcp/` e `docs/mcp.md` (achados da revisão 175):**
   - **[Médio] Rechecar zona e papel após espera no semáforo `hold` (`internal/mcp/limits.go:120-133`, `tools_records.go:260,300`, `tools_history.go:144,179`):** igual a `internal/api/limits.go:136-154`, se `s.hold(r)` precisou esperar por vaga em `s.large`, revalidar acesso e papel atualizado na zona antes de prosseguir com `list_records` e `get_history` (evitando usar papel antigo após rebaixamento/revogação/recriação da zona durante a espera). Adicionar teste dedicado provando a rechecagem após espera em `s.large`.
   - **[Baixo] `docs/mcp.md:24`:** corrigir a descrição do status HTTP de `writes_stopped` (retorna HTTP `200 OK` com resultado MCP `isError: true` e `code: "writes_stopped"`, enquanto `not_ready` retorna HTTP `503`).
   - **[Baixo] `internal/mcp/catalog.go:353`:** não descartar erro de sistema/revogação de `Check(ManageServer)` em `allowedTools` (distinguir `auth.ErrDenied` de erros de leitura/revogação).
   - **[Baixo] `internal/mcp/tools_zones.go:434`:** normalizar ponto final opcional em `confirm_zone` de `delete_zone` (ex.: `zone: "example.com."` e `confirm_zone: "example.com."` aceito como equivalente a `"example.com"`).
   - **[Baixo] Cobertura de testes:** estender `TestPermissionRecheckInTransactionAndWritesStopped` para cobrir também `restore`, `create_zone`, `delete_zone` ou `dry_run`, e adicionar caso `acme_only` com alvo fora do escopo combinado com erro de validação no mesmo lote.
2. **`internal/cert/` (achados da revisão 174):**
   - **[Médio] Vetor canônico independente RFC 7638 (`internal/cert/acme_test.go`):** testar `jwkThumbprint` contra um vetor canônico explícito independente (sem reutilizar a função de produção), matando mutações na ordem dos campos `crv`/`kty`/`x`/`y`.
   - **[Médio] Teste determinístico de zero-padding ES256 JWS (`internal/cert/acme_test.go`):** testar assinatura/formatação `r||s` de 64 bytes com `r` ou `s` tendo `< 32` bytes (leading `0x00`), matando a mutação `copy(sig[:32], r.Bytes())`.
   - **[Médio] Handshake TLS-ALPN-01 com SNI divergente/vazio enquanto desafio está ativo (`internal/cert/acme_test.go`):** provar que `GetCertificate` recusa SNI errado/vazio *durante* um desafio ativo (matando a mutação que ignora `hello.ServerName`).
   - **[Baixo] Endurecimentos defensivos:**
     - Em `internal/cert/acme_client.go`: adicionar `CheckRedirect` recusando redirecionamento para `http://` ou URL com credenciais/inválida; usar `u.Hostname() == ""` e rejeitar `#` vazio (`strings.Contains(raw, "#")`) em `validateACMEURL`.
     - Em `internal/cert/acme.go:730`: seguir RFC 8737 §3 exigindo que o cliente anuncie `ALPNProto` exclusivamente (`len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == ALPNProto`) para servir o cert de desafio TLS-ALPN-01.
     - Em `internal/cert/cert.go`: garantir que `Reload()` atualize estado de erro para que uma restauração posterior com mesmo `mtime`/tamanho não fique presa em `RenewalFailing = true` no fast path e dispare recuperação limpa em `Watch()`.

## Critérios de aceite

- [ ] Todas as 4 mutações que antes sobreviviam (3 em `internal/cert`, 1 em `internal/mcp/limits.go`) agora falham os testes.
- [ ] `make check` passa por inteiro (mantendo `internal/cert >= 85%` e `internal/mcp >= 85%` em Linux) e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
