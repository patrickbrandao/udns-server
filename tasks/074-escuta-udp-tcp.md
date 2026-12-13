---
id: "074"
status: aberta
responsavel:
reservada-em:
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: ["082"]
arquivos: [internal/server/, docs/, CHANGELOG.md]
---

# Escuta UDP e TCP

## O que fazer

Escuta em IPv4 e IPv6 nos endereços da configuração, separada da resposta (que recebe por uma função).

- Tamanhos de UDP, `TC`, resposta saindo do endereço que recebeu a consulta quando a escuta é em todos os endereços.
- TCP: várias consultas por conexão, respostas fora de ordem, 10 s sem uso, 1000 conexões no total e 50 por origem;
  cliente lento não prende recursos além do limite.
- Limite de respostas por rede de origem, com memória limitada e redes isentas; `QR` ligado é descartado.
- O custo de ler uma mensagem hostil conta como abuso: recusar cedo com a função da 082, antes de ler o corpo.
- Buffers reaproveitados nunca mudam enquanto uma mensagem lida deles está em uso.
- Encerramento dentro do prazo da specs/016. A ligação em `cmd/` é da F2.

## Critérios de aceite

- [ ] Cada limite tem teste com clientes reais em UDP e TCP, em IPv4 e IPv6.
- [ ] O limitador não cresce sem limite com origens aleatórias; `-race` limpo.
- [ ] Definition of Done (specs/002) atendida
