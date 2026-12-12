# D-0021 — Administrador, editor e leitor

Status: aceita
Data: 2026-12-11

## Contexto

Cada cliente deve ver só as próprias zonas.

## Decisão

O administrador controla contas, zonas e servidores. Editor e leitor são atribuídos por zona.

## Motivo

Cobre equipe e clientes com poucas regras. Acrescentar permissões depois custaria caro.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Um único operador, ou vários administradores com acesso total: não serve para hospedar domínios de clientes.
- Papel de dono por zona: mais regras para pouco ganho agora.
- Permissões por registro e ação: bem mais complexo de testar e explicar.

## Consequências

- Só administradores criam contas e zonas.
