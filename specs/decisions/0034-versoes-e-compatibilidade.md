# D-0034 — SemVer e versões vizinhas

Status: aceita
Data: 2026-12-11

## Contexto

Servidores de um grupo são atualizados em momentos diferentes.

## Decisão

SemVer. Cada versão sincroniza com a imediatamente anterior, então os servidores são atualizados um por vez. Publicação por tag, com binários e imagem assinados.

## Motivo

Permite atualizar sem parar a sincronização e sem congelar o protocolo.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Exigir a mesma versão em todos: a sincronização pararia durante a atualização.
- Compatibilidade em toda a versão major: limitaria mudanças por muito tempo.

## Consequências

- "Versão" aqui é cada minor (0.1, 0.2). Pular uma exige passar pela intermediária.
