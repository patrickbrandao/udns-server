---
id: "175"
status: em-andamento
responsavel: agy/api-175
reservada-em: 2026-12-17
papel: api
fase: F4
spec: specs/012-mcp.md
depende-de: []
arquivos:
  - internal/mcp/
  - docs/mcp.md
  - docs/README.md
  - CHANGELOG.md
---

# Servidor MCP por HTTP (`/mcp`) com as 10 ferramentas e matriz completa de papéis

## O que fazer

Implementar o pacote `internal/mcp/` cumprindo integralmente `specs/012-mcp.md`, `specs/010-contas-e-acesso.md`, `specs/009-api-http.md`, `specs/003-infraestrutura-e-operacao.md` e `D-0053`:

1. **Transporte HTTP e protocolo MCP (`internal/mcp/`):**
   - Handler HTTP montado em `/mcp` (Streamable HTTP sobre JSON-RPC 2.0, protocolo `2025-03-26`, aceitando também negociação de `2024-11-05` em `initialize`, conforme `D-0053`).
   - Suportar métodos MCP: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`. Recusar métodos desconhecidos com código JSON-RPC `-32601` e payloads inválidos com `-32700` / `-32600` / `-32602`. Limite de tamanho de corpo (ex.: 1 MiB) e timeout/limites coerentes com `internal/api`.
   - **Autenticação e segurança:**
     - Exige `Authorization: Bearer <token>` validado via `auth.Manager` (mesmo token de API).
     - **Recusa** cookie de sessão web (`__Host-udns-session`) e credenciais Basic/senha (`401`/`403`, `specs/012:21`).
     - Aplica a mesma regra de transporte seguro (`specs/003`, `D-0053`): recusa HTTP sem criptografia fora de loopback ou proxy confiável HTTPS.
     - Recheca permissão do token na hora de gravar dentro da transação do `store` (`D-0053`, igual `internal/api`).
     - Registra origem **`store.SourceMCP`** (`"mcp"`) em todo lote gravado no histórico (`specs/012:15`).
2. **Visibilidade dinâmica e catálogo das 10 ferramentas (`specs/012:22-37`):**
   - `tools/list` retorna **exclusivamente** as ferramentas que o token autenticado tem permissão de usar em pelo menos uma zona (ou no servidor inteiro, para `create_zone`, `delete_zone`, `get_servers` — lembrando que token de administrador com lista de zonas restrita não faz operações globais do servidor, conforme `D-0053`!). Token `acme_only` vê apenas as ferramentas compatíveis com seu escopo restrito (`list_zones`, `get_zone`, `list_records`, `apply_changes` restrito a `_acme-challenge` TXT).
   - **10 ferramentas obrigatórias:**
     1. `list_zones` (papel mínimo: leitor; filtra apenas zonas acessíveis ao token)
     2. `get_zone` (leitor)
     3. `list_records` (leitor; filtros por `name`, `type`, `cursor`, `limit`)
     4. `apply_changes` (editor; exige `version` lida para controle otimista, suporta `dry_run` opcional, aplica restrição `acme_only` em cada mudança e falha o lote inteiro se alguma sair do escopo)
     5. `get_history` (leitor; mesmas regras da API — sem TSIG/permissões e histórico pré-recriação só para admin)
     6. `restore` (editor; exige `version` / confirmação, suporta `dry_run`)
     7. `create_zone` (administrador global; exige confirmação de parâmetros válidos)
     8. `delete_zone` (administrador global; anotada com `annotations: { destructiveHint: true, readOnlyHint: false }`, **exige `confirm_zone` exatamente igual ao nome da zona** e `version` lida — recusa se `confirm_zone` ausente ou diferente!)
     9. `get_dnssec` (leitor; estado e registros DS, nunca expõe chave privada)
     10. `get_servers` (administrador global; estado do grupo via `SyncProvider`)
   - **Proibição estrita (`specs/012:36-37`):** nenhuma ferramenta de contas, senhas, tokens, permissões, chaves TSIG ou troca/ativação/desativação de chave DNSSEC.
   - **Segurança contra prompt injection via TXT (`specs/012:51`):** registros TXT com conteúdo malicioso (JSON, instruções, caracteres de controle) são sempre devolvidos como dados estruturados na resposta de `tools/call` e **nunca** influenciam descrições ou schemas de `tools/list`.
3. **Testes rigorosos e documentação (`internal/mcp/*_test.go`, `docs/mcp.md`):**
   - **Matriz completa de papéis (`specs/012:50`):** testar TODAS as 10 ferramentas (tanto `tools/list` quanto `tools/call`) contra todos os atores: sem credencial, cookie de sessão web (recusado), token inválido/expirado/revogado, conta desativada, `viewer` (na zona e fora da zona), `editor` (na zona e fora da zona), `administrator` com lista de zonas, `administrator` global, e token `acme_only` (TXT em `_acme-challenge` permitido vs qualquer outro registro/nome recusado).
   - Testar `delete_zone` sem `confirm_zone` / com `confirm_zone` errado / com versão desatualizada; testar `apply_changes` com conflito de versão (`version` antiga) e confirmar `Source == "mcp"` no histórico; testar TXT contendo texto de injeção de prompt comprovando `tools/list` inalterado; testar HTTP inseguro recusado; testar com `-race`.
   - Criar `docs/mcp.md` (em inglês: endpoint `/mcp`, autenticação Bearer, lista das 10 ferramentas, segurança e exemplo de configuração em clientes MCP) e acrescentar entrada em `docs/README.md` e `CHANGELOG.md`.

## Critérios de aceite

- [ ] Todas as 10 ferramentas de `specs/012` funcionando via HTTP JSON-RPC 2.0 em `/mcp`, gravando com origem `mcp` no histórico.
- [ ] Matriz completa de papéis passa em `tools/list` e `tools/call` para todas as 10 ferramentas; cookie web e HTTP inseguro recusados; `delete_zone` exige `confirm_zone`.
- [ ] Cobertura Linux `internal/mcp >= 85%`; `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
