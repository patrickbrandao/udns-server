# D-0011 — Segredo compartilhado entre servidores

Status: aceita
Data: 2026-12-11

## Contexto

A conexão entre servidores transporta zonas, contas e chaves DNSSEC.

## Decisão

Os servidores se autenticam com um segredo único do grupo. Ele fica na configuração local, em arquivo com permissão restrita ou variável de ambiente, e nunca no banco.

## Motivo

Escolha do usuário pela simplicidade de configuração.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Identidade por servidor, com convite de uso único: não escolhida pelo usuário.
- Certificados emitidos por uma CA do operador: mais trabalho para instalar e renovar.

## Consequências

- Risco aceito: quem obtém o segredo alcança todas as zonas, contas e chaves.
- Remover um servidor comprometido exige trocar o segredo em todos.
- Durante a troca, o segredo antigo e o novo são aceitos, para não interromper a sincronização.
