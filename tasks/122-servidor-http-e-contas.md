---
id: "122"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: []
arquivos: [internal/api/, internal/auth/, internal/config/, internal/metrics/, cmd/, Dockerfile, deploy/, openapi.yaml, docs/, CHANGELOG.md]
---

# Servidor HTTP, sessão e contas

## O que fazer

1. Escutas HTTP e HTTPS de `serve`, nos três modos da specs/003, com IP do cliente e `X-Forwarded-Proto` só de proxy listado. Certificado por arquivo,
   recarregado quando muda (ACME fica para a F4). Prazos e limites de cabeçalho, corpo (1 MB) e conexões.
2. Base comum: RFC 9457, códigos do contrato, `ETag`/`If-Match`, cursores, limite de 20 requisições por segundo, registro de acesso sem corpo,
   proteção contra requisição forjada de outro site, cabeçalhos de segurança.
3. Rotas: `/session`, `/me`, `/me/password`, `/status`, `/users`, `/users/{user}/permissions`, `/tokens` e `/openapi.json`.
4. Troca obrigatória da senha: até ela, só `/me`, `/me/password` e sair.
5. Login, sessão e token em HTTP sem criptografia recusados, com as exceções da specs/003 (D-0053); ajustar o contrato, que hoje só recusa o login.
6. As respostas dos testes passam por `contract.Load`, `Find`, `Check` e `CheckUnrouted` (`internal/api/contract`), e a matriz de papéis por `Operation.Refusal`.
7. `udns-server admin reset-password`, também com o servidor rodando (um só processo por pasta de dados): decidir e documentar como.
8. Partida: sem dados, sem `sync.new_group` e sem `sync.peers`, `serve` não inicia e explica as duas opções (specs/016); com `new_group`, cria o primeiro
   administrador. Escutas novas entram em `parts()` (`cmd/udns-server/parts.go`) e em `s.listeners`; campo novo de `system` é classificado em `systemFields`.
9. Expor em `/metrics` as contagens e os tempos das respostas (112). Se a 112 ainda não estiver em `main` ao fim, deixar de fora e relatar.
10. Limite de memória do Go: com 80 MB em uso, 100 logins simultâneos levaram o contêiner a 241 de 256 MiB; com `GOMEMLIMIT=160MiB`, a 183. `serve` o
    ajusta pelo limite do contêiner, respeita `GOMEMLIMIT` do operador e registra o valor na partida.
11. Nome de conta: contrato e `admin.username` com a regra de `internal/auth` (D-0053); `admin.password` comum reprova também em `config check`.
12. Aviso no log e em `/status` quando não há administrador ativo.
13. Nome digitado em login recusado só vai ao registro se a conta existir: pode ser uma senha no campo errado.

## Critérios de aceite

- [ ] Os três modos têm teste, inclusive com cabeçalho forjado e com vários proxies.
- [ ] Cada rota tem teste para cada papel e sem permissão, gerado a partir do `openapi.yaml`: rota sem teste reprova.
- [ ] Toda resposta dos testes é validada contra o `openapi.yaml`.
- [ ] O cliente lento, o corpo enorme e a conexão parada não prendem o servidor.
- [ ] Todo dado novo tem linha na specs/004 (a sessão principal altera a spec, a pedido).
- [ ] Definition of Done (specs/002) atendida
