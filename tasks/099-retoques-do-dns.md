---
id: "099"
status: em-andamento
responsavel: dns
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/dns/, internal/server/, docs/dns.md]
---

# Retoques do DNS

Achados baixos da revisão da 095 (`f9c6db8`, aprovada). O código está certo; mudam testes e textos.

## O que fazer

1. **`docs/dns.md:156-158`:** o corte em cerca de 10 s no total só acontece com quem lê devagar a ponto de não abrir espaço para o próximo
   envio (medido: 1.000 e 2.500 B/s cortados em 10,6 s; 4.000 B/s recebeu tudo em 28,2 s).
2. **`respond.go:267`:** teste por UDP de `AddAdditional(&a.b, a.tcp)`: MX para dois alvos, o primeiro com um conjunto que não cabe e o
   segundo com 1 A; nenhum adicional sai. Trocar por `true` passa hoje.
3. **`socket.go:24` e `:46`:** `TestSocketOptions` lê com as mesmas constantes do código. Comparar com o literal 10 e conferir o efeito, por
   exemplo o temporizador da entrada FIN-WAIT-2 em `/proc/net/tcp`.
4. **`listen_test.go:948-950`:** o teto de `TestSocketErrors` dobra a pausa sem limite, e o produto para em 1 s: com a goroutine do teste
   parada por mais de 4,3 s, reprova sem defeito.
5. **`listen_test.go:533-540`:** `TestFinish` enche os buffers com prazo de 50 ms; parada maior que isso reprova sem defeito.
6. **Lacunas:** conjunto que começa exatamente em `maxPointer` (`rrset.go:203`); guarda de fechamento em `tcp.go:90`; `pause = 0` do UDP
   em `listen.go:332`.
7. **Textos:** `docs/dns.md:166`, o pior caso a 200 conexões por segundo é de cerca de 14.000 entradas (10 s mais 60 s); `zone.go:344`, para
   SVCB e HTTPS o custo de um conjunto que não cabe cresce com os registros dele.

As linhas citadas são do commit revisado.

## Critérios de aceite

- [ ] Cada teste novo reprova sem a linha que protege, em todas as execuções.
- [ ] Os itens 4 e 5 passam com a pausa da revisão (4,4 s e 60 ms) inserida no teste.
- [ ] Definition of Done (specs/002) atendida
