---
id: "144"
status: em-andamento
responsavel: api
reservada-em: 2026-12-15
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: ["139"]
arquivos: [openapi.yaml, internal/api/, web/src/, web/scripts/browser/, docs/api.md, docs/web-interface.md, CHANGELOG.md]
---

# Conta esperada na gravação — achados da revisão da 141

Antes da 0.0.3. As linhas citadas são do commit cc002eb.

## O que fazer

1. **Média: mudanças de uma conta ainda podem ser gravadas como de outra.** Com duas abas, a página do `admin` gravou como `grace`, sem aviso, em dois casos: outra conta
   entra enquanto a aba carrega, e a resposta do login se perde depois de o cookie ser gravado. O aviso entre abas não basta: só o servidor sabe de quem é o cookie.
   - A interface envia, em toda requisição com sessão, o nome da conta que a pessoa vê, em um cabeçalho próprio. Se a sessão for de outra conta, o servidor recusa
     com código próprio, sem gravar nada, e a interface pede de novo a senha da conta da página.
   - O cabeçalho é opcional no contrato, para não quebrar outros clientes, e não vale como credencial. Nome comparado pela mesma regra do login.
   - Corrigir também a ordem em `SessionProvider.tsx` (`inUse` descarta o aviso enquanto a conta carrega; três conferências de `during !== turn.current` sem teste).
2. **Baixa:** releitura do papel que falha impede as seguintes (`ZoneLayout.tsx`, `readRole`).
3. **Baixas, regras sem teste:** os três filtros de `shows` (`RecordsPage.tsx`); "Use your value" para quem perdeu o papel (`ReviewDialog.tsx`); a condição que evita
   releitura sem fim (`ZoneLayout.tsx`).
4. **Baixa (da revisão da 134):** atualizar `docs/api.md:223-248` (números e texto pré-134 sobre zona de 49 mil conjuntos) apontando para `docs/performance.md`.

## Critérios de aceite

- [ ] Os dois casos do item 1, no Chrome com duas abas reais e o servidor real, não gravam nada e pedem a senha; falham no código atual.
- [ ] Um teste percorre as rotas de escrita do contrato com o nome de outra conta: todas recusam, e nada muda.
- [ ] Cada regra dos itens 1 a 3, desfeita, reprova.
- [ ] Definition of Done (specs/002) atendida
