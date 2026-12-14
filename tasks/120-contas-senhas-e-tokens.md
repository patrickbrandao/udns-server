---
id: "120"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/010-contas-e-acesso.md
depende-de: []
arquivos: [internal/auth/, go.mod, go.sum, docs/accounts.md, docs/README.md, CHANGELOG.md]
---

# Contas, senhas, sessões e tokens

## O que fazer

Pacote `internal/auth`, sem HTTP, sobre `internal/store`:

1. Senhas: regras da specs/010, lista de senhas comuns embutida (licença compatível com Apache 2.0, com a origem anotada) e Argon2id de
   `golang.org/x/crypto`. O custo respeita 256 MB e 1 CPU: limite de cálculos simultâneos, com fila limitada, para que tentativas de login não
   derrubem o servidor nem atrasem o DNS.
2. Login: limites por conta e IP e por IP, com memória limitada mesmo com muitos IPs e contas inventadas; IPv6 contado por rede. Mesma mensagem e
   mesmo tempo para conta inexistente, senha errada e conta desativada.
3. Sessões: só na memória do servidor, 30 minutos sem uso e 24 horas no máximo; trocar a senha, desativar ou excluir a conta encerra na hora.
4. Tokens: valor com prefixo reconhecível, mostrado uma vez; o banco guarda só o resumo. Zonas, papel, expiração, e alcance recalculado a cada uso.
5. Uma única função decide o que uma conta, sessão ou token pode fazer em uma zona. API, MCP e DNS UPDATE vão usá-la.
6. Primeiro administrador e proteção do último administrador ativo, conforme a specs/010. Duas gravações simultâneas não podem deixar o grupo sem administrador neste servidor.

## Critérios de aceite

- [ ] A tabela de papéis passa inteira, por conta, sessão e token, com permissão perdida no meio da sessão.
- [ ] Nenhuma combinação de token e permissão alcança zona fora do alcance da conta, em teste com combinações geradas.
- [ ] Limites de tentativa e prazos de sessão testados com relógio simulado.
- [ ] Senha e token não aparecem em log, erro nem histórico.
- [ ] Com 100 logins simultâneos, a memória fica abaixo do limite declarado em `docs/accounts.md`.
- [ ] Definition of Done (specs/002) atendida
