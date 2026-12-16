---
id: "164"
status: em-andamento
responsavel: agy/web-164
reservada-em: 2026-12-16
papel: web
fase: F3
spec: specs/011-interface-web.md
depende-de: []
arquivos:
  - web/src/
  - web/scripts/
---

# Conectar telas da F3 (chaves TSIG, servidores e avisos de sincronização) à API real

## O que fazer

Conectar todas as telas e avisos da fase F3 (`specs/011-interface-web.md`, `specs/008-sincronizacao.md`, `specs/013-acme-e-dns-update.md`) à API real entregue na tarefa 161:

1. **Reativar navegação da F3:**
   - Exibir novamente os itens de menu/aba da F3 ocultados na F2 (`Servers` para administradores; aba `TSIG keys` na zona para editores e administradores), mantendo as telas da F4 (`Logs & audit`) ocultas até a F4.
2. **Tela de chaves TSIG (`TsigKeysPage`):**
   - Conectar `GET /zones/{zone}/tsig-keys`, `POST /zones/{zone}/tsig-keys` (criação com `name`, `algorithm` `hmac-sha256`/`hmac-sha512`, `acme_only`, `acme_name`, `expires_at`, exibição única do segredo em `SecretDialog` e aviso de resposta perdida `OnTheList`) e `DELETE /zones/{zone}/tsig-keys/{key}` (com `If-Match` e tratamento de `412 version_conflict`).
   - Garantir que `viewer` não veja nem alcance a tela/ações de TSIG keys.
3. **Tela de servidores (`ServersPage`) e avisos globais de sincronização:**
   - Conectar `GET /servers` e `DELETE /servers/{server}` (com `If-Match`, confirmação explícita orientando a trocar o segredo do grupo se houver suspeita de comprometimento conforme `specs/008:118-119`, tratamento de `409 own_server` e `412 version_conflict`, botão de remoção desabilitado/oculto para `self: true`).
   - Verificar e conectar os avisos fixos de estado de sincronização (`isolated`, `delayed`, `partial`, `waiting`), avisos de `missing_secrets` e avisos de `_acme-challenge` com mais de 24 h (`stale_challenges`) na tela da zona (`specs/013:55-56`), respeitando todas as regras de responsividade/360px/foco/WCAG AA de `specs/011`.
4. **Recuperação DNSSEC com chave privada perdida (`lost_private`):**
   - Quando a API retornar erro `secret_missing` em `confirm-ds` ou `confirm-ds-removed` na `DnssecPage`, oferecer ao administrador confirmação explícita para prosseguir com `lost_private: true`.
5. **Testes unitários e navegador real:**
   - Estender testes Vitest em `web/src/` (mantendo cobertura >= 70% — idealmente ~97% — e orçamento de primeiro acesso <= 500 KB).
   - Estender `web/scripts/browser/real.mjs` para cobrir `TsigKeysPage` (criar, copiar segredo, excluir, erro/conflito) e `ServersPage` (listar servidores, estado, erro) contra o binário real `udns-server`, e rodar `make web-browser`.

## Critérios de aceite

- [ ] `TsigKeysPage` e `ServersPage` conectadas à API real e visíveis conforme o papel da conta; telas F4 continuam ocultas.
- [ ] Avisos de sincronização (`isolated`/`delayed`/`partial`), `missing_secrets`, `stale_challenges` (> 24 h) e fluxo `lost_private` no DNSSEC funcionando e testados.
- [ ] `make web-browser` passa em light 1280px e dark 360px sem falhas nem violações WCAG AA; orçamento de primeiro acesso <= 500 KB.
- [ ] `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
