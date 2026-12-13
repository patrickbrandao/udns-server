---
id: "082"
status: em-andamento
responsavel: agente dns (opus)
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/dns/, docs/dns.md, CHANGELOG.md]
---

# Leitura de mensagens hostis: custo e robustez (antes da 074)

## O que fazer

Achados da revisão da 070 (`f2b783e`, aprovada). Nenhuma porta é aberta antes desta tarefa.

1. **Média, segurança: custo de CPU.** A pior mensagem custa 211 ns por byte na leitura, contra 2,2 de uma consulta comum:
   148 µs em 1232 bytes e 13,8 ms em 64 KB. Cerca de 67 Mbit/s com origem forjada ocupam um núcleo.
   - Em `Unpack`, limite de passos por mensagem, proporcional ao tamanho, que nenhuma mensagem legítima atinge; acima dele,
     FORMERR (`name.go:224`, `message.go:103`).
   - Uma função barata que recuse cedo, só pelo cabeçalho, a QUERY que nenhum cliente legítimo faz: ANCOUNT ou NSCOUNT
     diferente de zero, ou ARCOUNT acima de 2 (OPT e TSIG). Não vale para UPDATE. A 073 e a 074 a usam.
2. **Média, pânico:** `Records` e `TSIG` fatiam fora do limite se o buffer mudar depois de `Unpack` (`rdata.go:101`). Uma
   escuta que reaproveita buffers comete esse erro, e o processo cairia (RF-03). Parar a leitura, sem pânico.
3. **Média, testes lentos:** com `-race` e cobertura atômica, o pacote leva 161 s; `TestRoundTrip` responde por 110 s,
   `TestUnpackMemory` por 32 s e `TestUnpackHostile` por 18 s. Reduzir repetições sem perder casos: o fuzzing cobre o volume.
4. **Baixas:** armadilhas do `Builder` (`Rollback` de marca anterior à pergunta ou já desfeita; `Reset` com `TC` ligado
   pelo cliente); documentar que `Records` expande até 51 vezes e só deve ser chamado depois de conferir o TSIG; OPT cujo
   dono é um ponteiro para a raiz.
5. **Lacunas de teste** achadas por mutação: RP com nomes comprimidos na escrita (`rdata.go:36`), `lower` com `Z`
   (`name.go:205`), parte acima de 63 bytes nos dados do `Builder` (`name.go:286`), ponteiro cujo segundo byte passa do
   RDLENGTH (`name.go:259`).

## Critérios de aceite

- [ ] Pior mensagem encontrada, medida em tempo de CPU: no máximo 1,5 ms em 64 KB e 30 µs em 1232 bytes.
- [ ] Mensagens legítimas grandes (64 KB com compressão máxima de servidores comuns) continuam aceitas.
- [ ] Fuzzing que altera o buffer depois de `Unpack` e chama toda a API de leitura não causa pânico.
- [ ] O pacote inteiro, com `-race` e cobertura atômica, em até 20 s de CPU.
- [ ] As quatro mutações reprovam.
- [ ] Definition of Done (specs/002) atendida
