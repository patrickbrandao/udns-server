---
id: "077"
status: em-andamento
responsavel: agente dados (opus)
reservada-em: 2026-12-13
papel: dados
fase: F1
spec: specs/007-armazenamento.md
depende-de: []
arquivos: [internal/store/, docs/storage.md, CHANGELOG.md]
---

# Zonas em memória

## O que fazer

1. Montar as zonas a partir do banco no início e trocar a cópia de uma vez, só depois de o banco confirmar a gravação.
   Leitura sem trava para as consultas, pela interface que `internal/server` define (`Zones() *dns.Zones`, vazio enquanto não
   houver a primeira cópia). Assinar mudanças (aviso aos demais pacotes).
2. **Uma só validação de zona.** `Commit` (076) e `dns.NewZone` (073) conferem as mesmas regras em separado: deixar uma, com
   os `Problem` da 073.
3. **Edição em zona já inconsistente** (specs/007, D-0053): edições simultâneas em servidores diferentes podem deixar a zona
   com um problema, como um MX que aponta para um CNAME. Uma edição é recusada só pelos problemas que ela introduz; os que já
   existiam viram aviso, devolvido a quem editou. Sem isso, até a renovação de um certificado seria recusada.
4. **Conjunto recebido que esta versão não aceita:** não entra na zona em memória. Registrar no log ao receber e ao iniciar, sem
   repetir a cada leitura. Definir e documentar a zona cujo SOA ou NS está nesse estado.

## Critérios de aceite

- [ ] Leitores concorrentes nunca veem um lote pela metade, inclusive um que toca várias zonas (`-race`).
- [ ] Depois de qualquer sequência de edições e lotes, a zona em memória é igual à montada do zero a partir do banco.
- [ ] Falha ou resultado desconhecido na gravação não muda a zona em memória antes da confirmação.
- [ ] 50 mil registros: tempo de início, memória e tempo de aplicar uma edição medidos contra RNF-01 e a meta de propagação.
- [ ] Definition of Done (specs/002) atendida
