---
id: "122"
status: aberta
responsavel:
reservada-em:
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: ["118", "119", "120"]
arquivos: [internal/api/, cmd/, openapi.yaml, docs/, CHANGELOG.md]
---

# Servidor HTTP, sessão e contas

## O que fazer

1. Escutas HTTP e HTTPS de `serve`, nos três modos da specs/003, com IP do cliente e `X-Forwarded-Proto` só de proxy listado. Certificado por arquivo,
   recarregado quando muda (ACME fica para a F4). Prazos e limites de cabeçalho, corpo (1 MB) e conexões.
2. Base comum: RFC 9457, códigos do contrato, `ETag`/`If-Match`, cursores, limite de 20 requisições por segundo, registro de acesso sem corpo,
   proteção contra requisição forjada de outro site, cabeçalhos de segurança.
3. Rotas: `/session`, `/me`, `/me/password`, `/status`, `/users`, `/users/{user}/permissions`, `/tokens` e `/openapi.json`.
4. Troca obrigatória da senha: até ela, só `/me`, `/me/password` e sair.
5. Login em HTTP sem criptografia recusado, com as exceções da specs/003.
6. `udns-server admin reset-password`, também com o servidor rodando (um só processo por pasta de dados): decidir e documentar como.

## Critérios de aceite

- [ ] Os três modos têm teste, inclusive com cabeçalho forjado e com vários proxies.
- [ ] Cada rota tem teste para cada papel e sem permissão, gerado a partir do `openapi.yaml`: rota sem teste reprova.
- [ ] Toda resposta dos testes é validada contra o `openapi.yaml`.
- [ ] O cliente lento, o corpo enorme e a conexão parada não prendem o servidor.
- [ ] Todo dado novo tem linha na specs/004 (a sessão principal altera a spec, a pedido).
- [ ] Definition of Done (specs/002) atendida
