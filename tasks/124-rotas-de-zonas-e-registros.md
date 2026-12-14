---
id: "124"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: []
arquivos: [internal/api/, openapi.yaml, docs/, CHANGELOG.md]
---

# Rotas de zonas, registros e restauração

## O que fazer

1. `/zones`, `/zones/{zone}`, `/rrsets`, `/batches`, `/history` e `/restore`, conforme o contrato, com filtros, cursores e simulação.
2. Zona fora do alcance responde 404, igual à de uma zona que não existe, também em tempo, cabeçalhos e limite de requisições.
3. Zonas reversas, com a barra da RFC 2317 na URL; registros inativos com o motivo.
4. Resultado desconhecido depois de erro de disco tem o código próprio; nenhum outro erro pode deixar algo gravado.

Da 120: passe `Name` e `Type` no pedido de acesso; sem eles, token só de ACME é recusado. A permissão é conferida antes da gravação, fora da transação do banco.

Da 123 (`docs/storage.md`): `PreviewRestore`, `Restore` e `Preview`; `Newest` é o `If-Match`. `NotRestored` pode citar chaves TSIG e permissões: filtrar conforme o papel. Acima do
limite, `*RestoreTooLargeError{Items}`. Edição que não pôde ser assinada em 10 s é recusada com `ErrNotSigned`.

## Critérios de aceite

- [ ] Duas edições simultâneas do mesmo conjunto: uma grava, a outra recebe 412 com o valor atual.
- [ ] A matriz de papéis passa em toda rota.
- [ ] Leituras em até 100 ms e gravações em até 300 ms em 99%, com 500 zonas e 50 mil registros; medida escrita em `docs/api.md`.
- [ ] Todos os tipos de `docs/dns.md` vão e voltam pela API sem mudar.
- [ ] Definition of Done (specs/002) atendida
