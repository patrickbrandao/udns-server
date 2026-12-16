---
id: "145"
status: em-andamento
responsavel: api
reservada-em: 2026-12-15
papel: api
fase: F2
spec: specs/003-infraestrutura-e-operacao.md
depende-de: ["132"]
arquivos: [docs/docker.md]
---

# Primeiro acesso na imagem com volume vazio

Achado baixo na revisão de conformidade da 129. O exemplo de `docs/docker.md` publica o DNS e explica como
habilitar HTTPS ou um proxy. Num volume vazio, faltam as credenciais para criar a primeira conta.

## O que fazer

Explicar como definir `admin.username` e `admin.password` no primeiro servidor do grupo, sem gravar senha
no histórico do terminal. Referenciar a seção "First administrator" de `docs/accounts.md`, a troca da senha
no primeiro acesso e a retirada das duas opções depois da troca. Manter o exemplo de uso só do DNS.

## Critérios de aceite

- [ ] Com volume vazio e as instruções da página, é possível entrar pela interface e trocar a senha inicial.
- [ ] Ao recriar o contêiner com o mesmo volume e sem as duas opções, a conta continua funcionando.
- [ ] Definition of Done (specs/002) atendida
