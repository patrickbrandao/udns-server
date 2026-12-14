---
id: "113"
status: em-andamento
responsavel: web
reservada-em: 2026-12-14
papel: web
fase: F2
spec: specs/011-interface-web.md
depende-de: []
arquivos: [web/, docs/web-interface.md, CHANGELOG.md]
---

# Ajustes da gravação na interface

Achados da revisão da 108 (`147be9a`, aprovada com ressalvas). Nenhum impede a F1. As linhas são desse commit.

## O que fazer

1. **Média, estado do servidor fora da tela na revisão longa** (`ReviewDialog.tsx:86`, `styles.css:384`): com 3 alterações em 360x568, ou 12 em qualquer
   tamanho, a linha "ns1 is isolated." rolou para fora quando se chega ao "Save". Mantê-la à vista junto do botão. O teste
   `reviewOverNotices` só confere ao abrir, com uma alteração. Uma mudança de estado com a revisão aberta deve ser anunciada.
2. **Baixa, "The change was already saved"** para alteração nunca enviada (`ZoneLayout.tsx:161`): "Discard all" não zera `unsure`.
3. **Baixa, falha de teste demora minutos** (`web/src/test/setup.ts:8`, `vite.config.ts:27-28`): 74 s para um teste reprovar, e um arquivo com defeito não
   terminou em 4 minutos. Esperar menos por elemento, com a medida em comentário, sem voltar a falhar por carga.
4. **Baixa, no celular, conferir o token perdido exige descartar o formulário** (`AccountPage.tsx:308`, `TsigKeysPage.tsx:248`).
5. **Baixa, filtro "Name"** redesenha todas as linhas a cada tecla (`RecordsPage.tsx:147`): medir com milhares de linhas carregadas e corrigir se pesar.
6. **Baixa, defeitos que passam:** `isThere` sem o TTL e sem ordenar (M13, M14); `unsure` não zerada no sucesso, no conflito e em `saved()` (M06,
   M11, M15); "already saved" sem tentativa anterior (M10); lista não relida depois de gravação incerta (M08b, M09b, M12); "Read" das
   configurações e restauração sem `settle` (M19, M20); zona reversa já criada reenviada (M22); texto "Your changes are still here" (M16).
7. **Com o contrato da API:** conferir `code` contra a lista do `openapi.yaml` antes de dizer que nada foi salvo (`client.ts:241`), e recusar
   resposta redirecionada, que pode virar um GET e parecer gravação.

## Critérios de aceite

- [ ] Com 12 alterações, nos sete tamanhos de `flows.mjs`, o estado do servidor está à vista quando o foco chega ao "Save".
- [ ] Cada defeito do item 6 reprova, plantado sozinho.
- [ ] Definition of Done (specs/002) atendida
