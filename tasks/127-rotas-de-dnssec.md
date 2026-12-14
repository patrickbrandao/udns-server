---
id: "127"
status: aberta
responsavel:
reservada-em:
papel: api
fase: F2
spec: specs/009-api-http.md
depende-de: ["124", "126"]
arquivos: [internal/api/, cmd/, openapi.yaml, docs/, CHANGELOG.md]
---

# Rotas de DNSSEC

## O que fazer

1. `GET /zones/{zone}/dnssec`: estado, DS pronto para copiar, próximo passo e prazo. `POST /zones/{zone}/dnssec/{action}`, só para administrador.
2. Ação fora de hora é recusada com o motivo e o instante em que passa a valer.
3. Desativar com DS publicado derruba a zona para quem valida: exigir a confirmação prevista no contrato.
4. Aviso ao ativar NSEC3 em zona sob `ip6.arpa`, sugerindo NSEC (specs/006), também no contrato.

Da 125: `Result.NotSigned` com `ErrSigningApart` não é falha: a edição entrou, e a zona está sendo assinada à parte.

Da 122: rota nova entra em `internal/api/routes.go`, sai de `pending` e ganha amostra em `samples` (`internal/api/matrix_test.go`).

## Critérios de aceite

- [ ] Matriz de papéis completa.
- [ ] O processo inteiro de ativação, troca e desativação passa pela API, com relógio simulado.
- [ ] A chave privada não aparece em nenhuma resposta, erro ou log, em teste que procura o valor.
- [ ] Definition of Done (specs/002) atendida
