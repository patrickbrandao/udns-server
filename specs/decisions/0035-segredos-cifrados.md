# D-0035 — Segredos cifrados com chave mestra local

Status: aceita
Data: 2026-12-11

## Contexto

O banco guarda chaves DNSSEC e TSIG.

## Decisão

Os segredos do banco são cifrados com uma chave mestra de cada servidor, em arquivo separado com permissão restrita.

## Motivo

Uma cópia do banco sozinha não revela os segredos.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só permissão de arquivo: toda cópia do banco exporia as chaves.
- Cofre externo: dependência externa para o DNS iniciar.

## Consequências

- Quem invadir o servidor como root ainda consegue ler os segredos.
- O segredo do grupo não está no banco (D-0011).
