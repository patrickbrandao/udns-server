---
id: "112"
status: aberta
responsavel:
reservada-em:
papel: dns
fase: F2
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/server/]
---

# Prazos da escuta nos testes

Achados das revisões da 105 e da 099. Nenhum defeito do produto.

## O que fazer

1. **Média, prazo que recomeça a cada leitura** (`internal/server/tcp.go`, `read()`): trocar os dois `io.ReadFull` por um laço que refaz
   `SetReadDeadline` a cada `Read` passa em todos os testes. Um cliente que manda um byte a cada 9 s seguraria a conexão para sempre.
   Teste de unidade com relógio controlado, sem prazo curto real.
2. **Baixa, `TestUDPBackoff`** (`listen_test.go:1021-1026` em `10e66c2`): não nota uma pausa que volta pela metade em vez de zerar e, com a pausa
   presa, reprova com a mensagem errada.

## Critérios de aceite

- [ ] Os dois defeitos reprovam, plantados um a um, com a mensagem certa.
- [ ] Definition of Done (specs/002) atendida
