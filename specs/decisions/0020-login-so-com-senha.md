# D-0020 — Login só com senha

Status: aceita
Data: 2026-12-11

## Contexto

O painel controla domínios públicos e fica exposto à internet.

## Decisão

Contas locais com senha, sem segundo fator. Compensações: senha de pelo menos 12 caracteres, limite de tentativas e login recusado em HTTP sem criptografia.

## Motivo

Escolha do usuário pela simplicidade.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Segundo fator (TOTP) opcional ou obrigatório: não escolhido pelo usuário.
- Login por OIDC no MVP: aumentaria o MVP.

## Consequências

- Risco aceito: uma senha vazada dá acesso às zonas da conta; a de um administrador, a todas.
- A documentação de uso avisa sobre esse risco.
