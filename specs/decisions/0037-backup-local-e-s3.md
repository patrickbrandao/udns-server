# D-0037 — Backup local cifrado e envio para S3

Status: aceita
Data: 2026-12-11

## Contexto

Um erro de exclusão se propaga para todos os servidores.

## Decisão

Backup diário em cada servidor, cifrado, com cópia local e envio para armazenamento compatível com S3. Há comandos para gerar e restaurar. A chave do backup é própria, definida pelo operador, e basta para restaurar tudo, inclusive as chaves DNSSEC.

## Motivo

Protege contra a perda de todos os servidores e contra banco corrompido.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só cópia local: não protege contra a perda de todos os servidores.
- Só por comando: fácil esquecer de agendar.
- Sem backup: as cópias entre servidores não protegem contra exclusão.

## Consequências

- Sem a chave do backup, ele não pode ser restaurado; ela é guardada fora do servidor.
