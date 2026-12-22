# D-0033 — Verificação 100% local

Status: aceita (revisada e confirmada definitivamente pelo usuário em 2026-12-22 após abertura pública do repositório)
Data: 2026-12-11 (atualizada em 2026-12-22)

## Contexto

Era preciso decidir onde os testes rodam.

## Decisão

Um comando local único reúne lint, tipos, testes, compilação e segurança. Um gancho de Git o executa antes do envio. As versões são geradas na máquina do mantenedor.

## Motivo

Escolha do usuário para começar simples.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- GitHub Actions desde o início, em camadas: não escolhido pelo usuário.
- Todos os testes na plataforma a cada mudança: demorado.

## Consequências

- Risco aceito: o gancho pode ser ignorado.
