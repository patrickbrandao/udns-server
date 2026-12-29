# D-0071 — Gestão completa de chaves privadas em Web, API e MCP

Status: aceita
Data: 2026-12-28
Emenda: D-0053

## Contexto

Até a F17, chaves DNSSEC não podiam ser importadas nem exportadas, chaves TSIG só podiam ser gerenciadas via sessão web (`D-0053`), o MCP bloqueava toda operação de chaves e os certificados/chaves TLS e chaves operacionais do nó não eram administráveis via interface. O usuário solicitou gestão completa de todas as chaves privadas em Web, API e MCP.

## Decisão

Emendar `D-0053` e atualizar `006-dnssec.md`, `010-contas-e-acesso.md` e `012-mcp.md` para oferecer gestão unificada de ciclo de vida de todas as chaves privadas (DNSSEC, TSIG, TLS/ACME do servidor e chaves operacionais locais) na Web, API e MCP. Tokens de API e MCP só podem operar chaves quando recebem explicitamente as capacidades opt-in `manage_keys` (ciclo de vida e importação) e `export_private_keys` (exportação de material privado). Na Web/API, a exportação suporta formatos cifrado por passphrase (`pkcs8_encrypted_pem`) e texto claro (`pkcs8_pem`/`bind_private`/Base64), exigindo reautenticação recente por senha na sessão ou `export_private_keys: true` no token. No MCP, a chave `mcp.key_management` tem padrão `lifecycle` (ciclo de vida completo sem exportação de material privado bruto), podendo ser elevada a `full` na configuração local.

## Motivo

Atende à gestão completa de chaves em todas as interfaces sem enfraquecer a proteção padrão contra tokens comuns vazados ou *prompt injection* em agentes MCP, preservando `D-0014` (CSK), `D-0035` (cifragem com `master.key`) e `D-0064` (zeragem com `clear()`).

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Liberar `mcp.key_management: full` por padrão sem opt-in na configuração: aumenta o raio de impacto em instalações MCP desatentas.
- Proibir exportação em texto claro ou vedar toda exportação após geração: impede migrações legítimas para BIND/outros servidores DNS e interoperabilidade TSIG/TLS.
- Integrar HSM físico ou cofre externo: continua rejeitada por `D-0035`.

## Consequências

- Cria a spec `020-gestao-de-chaves-privadas.md` (fase F20, versão `0.17.0`).
- Emenda `D-0053` e atualiza `000`, `003`, `004`, `006`, `009`, `010`, `011`, `012`, `013`, `016` e `PLAN.md`.
- Toda operação sobre material privado gera auditoria `security` e nunca escreve chaves em logs ou histórico.
