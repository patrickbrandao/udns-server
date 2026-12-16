---
id: "152"
status: em-andamento
responsavel: web
reservada-em: 2026-12-16
papel: web
fase: F2
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/src/]
---

# Achados da revisão da 128 — RestoreDialog, cobertura de DnssecPage e TsigKeysPage

Achados da revisão independente da tarefa 128 (`e96753f`).

## O que fazer

1. **Média (`web/src/pages/zone/RestoreDialog.tsx`):** quando `POST /zones/{zone}/restorations?dry_run=true` retorna `warnings` ou `problems` gerais (`index: null`, com `name` e `type` preenchidos — por exemplo, conjuntos inativos que não retornam ou problemas de zona com `e.Index < 0`), `generalWarnings` e `Findings` devem prefixar `item.name` e `item.type` (assim como `FindingList` já faz em `ReviewDialog.tsx`), para que o operador saiba qual conjunto foi afetado. Exibir `generalWarnings` também se `changes.length === 0`.
2. **Baixa (`web/src/pages/zone/DnssecPage.tsx` e `web/src/changes.test.tsx`):** cobrir em teste que `if (mayBeDone(error)) resource.drop()` em `DnssecPage.tsx:147` aborta/descarta uma leitura `GET /zones/{zone}/dnssec` em andamento (de modo que remover essa linha faça a suíte Vitest reprovar).
3. **Baixa (`web/src/pages/zone/TsigKeysPage.tsx`):** ao acessar `/zones/:zone/tsig-keys` diretamente enquanto a rota F3 ainda não existe (ou quando o carregamento da lista falha), não manter ativo o botão `"New key"` junto ao erro `"Could not load keys"`.

## Critérios de aceite

- [ ] `RestoreDialog` mostra `name` e `type` nos avisos e problemas gerais (`index: null`) quando presentes, coberto por teste unitário.
- [ ] Remover `if (mayBeDone(error)) resource.drop()` em `DnssecPage.tsx` faz a suíte Vitest reprovar.
- [ ] `TsigKeysPage` não oferece o botão `"New key"` quando a lista não carregou (erro/F2), coberto por teste unitário.
- [ ] `make check` passa com cobertura >= 70% e orçamento <= 500 KB.
- [ ] Definition of Done (specs/002) atendida
