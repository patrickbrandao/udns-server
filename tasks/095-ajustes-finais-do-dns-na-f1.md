---
id: "095"
status: em-andamento
responsavel: dns
reservada-em: 2026-12-13
papel: dns
fase: F1
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [internal/dns/, internal/server/, docs/dns.md, CHANGELOG.md]
---

# Ajustes finais do DNS na F1

Reúne os achados baixos das revisões da 092, da 088 e da 091. As três chegaram.

## O que fazer

Da revisão da 092 (`d9efd7c`, aprovada):

1. **Cliente que nunca fecha o seu lado** deixa entradas FIN-WAIT-2 por 60 s fora da tabela, sem dados (`tcp.go:150`): medido, 39.999
   entradas com 2.000 conexões por segundo. Avaliar `TCP_LINGER2` de 10 s na escuta; se não valer, dizer o limite em `docs/dns.md`.
2. **Leitor lento** (`socket.go:85`): o sistema corta em cerca de 10 s no total, e não 10 s por resposta como diz `docs/dns.md`. Ajustar
   a frase, sem mexer no socket.
3. **Testes:**
   - pausa de erro em UDP (`listen_test.go:857`): sem ela, o teste só falhou 2 vezes em 20; medir cada tipo quando a contagem
     dele é atingida;
   - guardas do `accept` (`tcp.go:91` e `:100`): sem teste;
   - estado CLOSING (`socket.go:132`): coberto só por acaso; caso em que o cliente fecha depois do FIN do servidor, sem ler.

Da revisão da 091 (`fb0f226`, aprovada):

4. **Chave falsa do TSIG** (`tsig.go:177`): um hash mais barato do mesmo tamanho passa em `TestTSIGSameWork`. Fixar que
   `noTSIGKeys[a]` dá o HMAC do algoritmo com segredo de zeros.
5. **`TestTSIGConstantTime`** (`tsig_test.go:458`): a exceção para `data` vale só para o receptor `tsigRecord`, e o comentário diz que o
   resultado dela não é seguido.
6. **`docs/dns.md:228`:** dizer a consequência: com o dnspython, não há como enviar assinatura truncada a este servidor.

Da revisão da 088 (`c1f9322`, aprovada):

7. **Glue em referência grande por TCP** (`zone.go:342`, `respond.go:268`): `AddAdditional` para no primeiro conjunto que não cabe,
   mesmo que um seguinte coubesse. A spec 005 promete "os conjuntos de glue inteiros que couberem": seguir tentando os seguintes.
   Caso: `sub` com `ns0` a `ns4` de 1000 A cada e `ns5` com 1 A; hoje o A de `ns5` fica de fora com cerca de 1.400 bytes livres.
8. **Custo de montar a zona** (`zone.go:371`, `zonecheck.go:207` e `:270`): é linear, mas por alvo de registro, e não por conjunto.
   50 mil NS, CNAME ou MX de 122 rótulos `\001` para um irmão que não existe: 0,34 s em macOS e até 0,42 s em contêiner com a máquina
   carregada; 10 MX por conjunto sem alvo: 0,47 s. Baratear a busca de chaves com prefixo comum longo, se for simples; se não for,
   dizer em `docs/dns.md` que o custo cresce com os registros e quanto custa a pior forma. Acrescentar essas formas ao `BenchmarkNewZone`.
9. **Ordem dos problemas de `NewZone`** (`zonecheck.go:150`): dentro de um nome, agora é por tipo. Dizer em `docs/dns.md`.
10. **Lacunas de teste** (o código está certo; mutações que sobreviveram):
    - `zonecheck.go:236-241`: SVCB ou HTTPS com parâmetros cujo alvo tem endereço na zona;
    - `zonecheck.go:216` e `:219`: alias para nome que não existe abaixo de uma delegação, alias em zona sem SOA e CNAME no nome de
      uma delegação;
    - `zonecheck.go:282`: SVCB com alvo `.` no topo da zona raiz;
    - `respond.go:218`, `:221` e `:363`: pânico depois de `reply.Zone` existir e terceira linha de log, com a contagem zerada.

As linhas citadas são dos commits revisados.

## Critérios de aceite

- [ ] Cada correção tem teste que reprova sem ela em todas as execuções, e não às vezes.
- [ ] Definition of Done (specs/002) atendida
