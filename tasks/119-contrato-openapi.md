---
id: "119"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: []
arquivos: [openapi.yaml, internal/api/, docs/api.md, docs/README.md, scripts/, Makefile, CHANGELOG.md]
---

# Contrato da API em `openapi.yaml`

## O que fazer

1. Escrever `openapi.yaml` (OpenAPI 3.1) com todas as rotas da specs/009, inclusive as que só serão implementadas na F3 e na F4, marcadas com a
   fase. Um arquivo só, com exemplos que usam nomes e redes reservados.
2. Decidir cada ponto da seção "Para a F2: o que a interface pede e a specs/009 não diz" de `tasks/ESTADO.md`, inclusive a parte sobre resultado
   incerto de gravação. Relatar cada decisão à sessão principal, que a registra em D-0053. Nada do que a specs/009 já fixa pode mudar.
3. Lista fechada de códigos de erro, com status, sentido e campos. Todo erro da API tem `code` e significa que nada foi feito, salvo o código próprio
   de resultado desconhecido.
4. Conferir o que o protótipo já assume em `web/src/api/` e `web/src/mock/`: onde o contrato for outro, listar para a tarefa 128.
5. Conferência do arquivo no `make check`, sem dependência nova no produto: sintaxe, referências, códigos usados e exemplos contra os esquemas. Se
   só houver caminho com ferramenta externa, usar uma de desenvolvimento, com versão fixa, e justificar.

## Critérios de aceite

- [ ] Toda linha da tabela da specs/009 tem rota, papel mínimo, `ETag`/`If-Match` onde couber, 401, 403, 404, 412, 422, 428 e 429 definidos.
- [ ] Cada ponto da lista do ESTADO tem decisão escrita no contrato ou em `docs/api.md`.
- [ ] Uma referência quebrada, um código fora da lista e um exemplo inválido reprovam em `make check`.
- [ ] Definition of Done (specs/002) atendida
