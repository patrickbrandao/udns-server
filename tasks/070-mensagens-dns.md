---
id: "070"
status: em-andamento
responsavel: agente dns (opus)
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/dns/, docs/, CHANGELOG.md]
---

# Mensagens DNS e EDNS(0)

## O que fazer

Ler e escrever mensagens DNS em `internal/dns`, sem importar outro pacote interno nem biblioteca DNS (D-0024).

- Cabeçalho, pergunta e seções; nomes com compressão na leitura e na escrita (RFC 1035), comparação sem distinguir
  maiúsculas (RFC 4343), texto com escapes; registros de tipo desconhecido (RFC 3597).
- EDNS(0) (RFC 6891): OPT, tamanho anunciado, versão, RCODE estendido, opções desconhecidas preservadas.
- Escrita com limite de tamanho e `TC`, sem registro cortado no meio; o OPT permanece na resposta truncada.
- Leitura segura: ponteiro de compressão só para trás, limite de nomes, sem alocação proporcional a contadores
  declarados e não confirmados, sem pânico. A leitura diz se o cabeçalho era legível (FORMERR ou descarte).
- API pensada para o caminho quente: escrita em buffer do chamador.

## Critérios de aceite

- [ ] Ler, escrever e ler de novo qualquer mensagem válida dá o mesmo resultado (teste por propriedade).
- [ ] Funções de fuzzing para mensagem e nome, com corpus inicial versionado; 5 minutos de cada sem falha.
- [ ] Casos de laço de compressão, contadores falsos, nome de 255 e 256 bytes, parte de 63 e 64 bytes.
- [ ] Definition of Done (specs/002) atendida
