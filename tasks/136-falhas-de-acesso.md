---
id: "136"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/010-contas-e-acesso.md
depende-de: []
arquivos: [internal/auth/, internal/api/, internal/store/, openapi.yaml, web/src/api/, web/src/mock/, web/src/pages/, docs/accounts.md, docs/api.md, docs/storage.md, CHANGELOG.md]
---

# Falhas de acesso achadas na revisão da 120 — SEGURANÇA, prioridade máxima

## O que fazer

1. **Média: gravação autorizada entra depois que a permissão foi retirada.** `SetPermission` e `DeletePermission` (`internal/auth/accounts.go:390` e `:413`) e as
   rotas de conjuntos, lotes e restauração (`internal/api/rrsets.go`) conferem o papel e só depois esperam a vez de gravar. Um administrador desativado
   ainda deixou 211 de 247 permissões gravadas, e um editor sem permissão teve 20 de 20 edições confirmadas. A permissão passa a ser conferida de novo na vez
   de gravar, dentro da gravação: quem já a perdeu recebe a recusa comum, e nada é gravado. Vale para toda gravação pedida por conta ou token: zonas, conjuntos,
   lotes, restauração, DNSSEC, contas, permissões e tokens. O que o próprio servidor grava e os lotes de outros servidores não passam por isso.
2. **Média: token de administrador vazado vira sessão e sobrevive à própria exclusão.** Um token não cria, altera nem exclui contas e permissões, nem redefine
   senha: só lê (specs/010). Essas rotas exigem sessão, e o contrato passa a dizê-lo.
3. **Média: quem tem uma conta, mesmo de leitor, ocupa a fila de login a partir de 7 redes, e ninguém mais entra.** Limitar também os logins certos e simultâneos
   por conta, com lugar sempre reservado para as outras. Corrigir o número em `docs/accounts.md`, que só vale para quem não tem conta.
4. **Média, só teste:** tirar `a.epoch != before.epoch` em `internal/auth/manager.go:187` (senha trocada durante a conferência do login) passa em todos os testes.
5. **Baixas:**
   - senha em forma Unicode decomposta é recusada, embora seja a mesma: normalizar senha e nome de conta em NFC antes de usar e de comparar, sem dependência
     nova fora de D-0024; se isso exigir uma, recusar o que não estiver em NFC no nome e relatar;
   - a sessão de administrador troca a própria senha sem informar a atual, por `UpdateAccount`: exigir a rota da própria senha;
   - requisição paralela à troca de senha pode derrubar a sessão que a trocou (`manager.go:225`);
   - sem teste: a trava de `CreateToken` (limite de 100 e nome único) e `manager.go:229` (`Caller` guardado não mantém a sessão viva);
   - nome de token com apenas U+2800, invisível, é aceito.

## Critérios de aceite

- [ ] Cada cenário dos itens 1 a 3 vira teste, que falha no código atual e passa no novo. O do item 1 segura a vez de gravar, sem depender de tempo.
- [ ] Nenhuma rota de gravação do contrato fica sem a conferência do item 1: um teste percorre a lista.
- [ ] Cada regra dos itens 4 e 5, desfeita, reprova.
- [ ] As metas de tempo não pioram: a conferência na vez de gravar não relê o banco inteiro.
- [ ] Definition of Done (specs/002) atendida
