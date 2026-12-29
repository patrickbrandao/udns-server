# 005 — Protocolo DNS

Status: aprovada
Depende de: 001

## Contexto

O protocolo é escrito neste projeto (D-0024). Esta spec fecha a lista de RFCs e o comportamento esperado, para que
possa ser testado contra outros servidores.

## Requisitos

- RF-01: atender às RFCs da tabela abaixo.
- RF-02: responder por UDP e TCP, em IPv4 e IPv6.
- RF-03: nunca encerrar o processo por causa de uma mensagem recebida.
- RF-04: limitar respostas por origem.
- RNF-01: metas de desempenho RNF-02 e RNF-03 de [000](000-visao-geral.md), com DNSSEC ativo.

### RFCs do núcleo

| Assunto | RFCs |
|---|---|
| Base | 1034, 1035, 2181, 4343 (maiúsculas e minúsculas), 4592 (curingas), 9619 (uma pergunta por mensagem) |
| Negação e cache negativo | 2308, 8020 |
| Tipos desconhecidos | 3597 |
| EDNS(0), EDE, ECS, EXPIRE, Padding, Report Channel e Zone Version | 6891, 8914 (Extended DNS Errors, F8), 7871 (EDNS Client Subnet opt-in, F13), 7314 (EDNS EXPIRE, F15), 7830/8467 (EDNS Padding 468 B em DoT/DoH/DoQ, F16), 9567 (Report Channel opt-in, F16), 9660 (EDNS Zone Version, F16) |
| TCP | 7766, 9210 |
| Tamanho de UDP | 9715 |
| ANY | 8482 |
| Registros | todos os RRtypes padronizados por RFCs ativas (D-0054), incluindo 1035, 1183 (AFSDB, RP), 1706, 1876 (LOC), 2230 (KX), 2782 (SRV), 2915/3403 (NAPTR), 3123 (APL), 3596 (AAAA), 3597 (`TYPEnnn` editável), 4025 (IPSECKEY), 4255/6594/7479/8709 (SSHFP), 4398 (CERT), 4408/7208, 4701 (DHCID), 5205/8005 (HIP), 6672 (DNAME), 6698/7218/7671 (TLSA), 6742 (NID, L32, L64, LP), 7043 (EUI48, EUI64), 7344 (CDS, CDNSKEY), 7477 (CSYNC), 7553 (URI), 7929 (OPENPGPKEY), 8162 (SMIMEA), 8482 (HINFO), 8659 (CAA), 8777 (AMTRELAY), 8976 (ZONEMD), 9460/9848 (SVCB e HTTPS, incluindo SvcParams `dohpath`, `ohttp`, `tls-supported-groups`, `docpath`, `pvd` e `oots` na F16), 9432/9460, 9606 (`RESINFO`), 9824 (`NXNAME` em bitmaps NSEC, F16), 9859 (`DSYNC`, F16) e 9886 (`HHIT`, `BRID`, F16). Recusam-se apenas tipos declarados obsoletos por RFC (D-0054). |
| DNS reverso | 1035, 3596, 2317 |
| DNSSEC | ver [006](006-dnssec.md) e, para síntese dinâmica `$GENERATE`/`Auto-PTR` com RFC 4470, [023](023-generate-dinamico-direto-e-reverso.md) |
| TSIG e DNS UPDATE | ver [013](013-acme-e-dns-update.md) |
| DoT, DoH (H1/H2/H3) e DoQ | ver [018](018-dot-e-doh.md) |
| Transferências (AXFR, IXFR, NOTIFY, XoT, XoQ, EDNS EXPIRE, Catalog Zones) | ver [019](019-transferencias-secundarias-e-catalogo.md) (F15: RFCs 1982, 1995, 1996, 5936, 7314, 9103, 9250, 9432) |

De cada RFC vale só o que se aplica a um servidor autoritativo. Transferência de zona e Catalog Zones seguem [019](019-transferencias-secundarias-e-catalogo.md) (D-0062).

## Comportamento

### Respostas

| Situação | Resposta |
|---|---|
| Nome e tipo existem | dados, com `AA` ligado |
| Nome existe, tipo não | sem dados, com SOA na seção de autoridade |
| Nome não existe | NXDOMAIN, com SOA na seção de autoridade |
| Nome só existe como pai de outro | sem dados, não NXDOMAIN |
| Curinga cobre o nome | dados sintetizados |
| Nome abaixo de uma delegação | referência com NS e os endereços (glue), sem `AA` |
| DS no ponto de delegação | respondido pela zona pai; se ela está aqui e não delega o nome, ou não está aqui, pela zona filha |
| CNAME | CNAME e, se o alvo estiver na mesma zona, os dados do alvo |
| DNAME (F8, RFC 6672) | DNAME no ancestral e CNAME sintetizado para o subdomínio; se o alvo sintetizado exceder 255 bytes, responde `YXDOMAIN` |
| ZONEMD (F8, RFC 8976) | digest canônico SHA-384/SHA-512 da zona no apex quando habilitado |
| Zona não hospedada | REFUSED |
| Servidor sem a primeira cópia completa | SERVFAIL |
| Zona que pode ter DS publicado e ainda não está assinada neste servidor | SERVFAIL, para o resolvedor tentar outro servidor |
| Consulta malformada | FORMERR, quando o cabeçalho for legível; senão, descartada |
| Operação não suportada | NOTIMP |
| NOTIFY (F15, RFC 1996) | tratado conforme [019](019-transferencias-secundarias-e-catalogo.md) (`NOTAUTH` se zona inexistente, não secundária ou desabilitada; `REFUSED` se origem/TSIG não autorizado; `NOERROR` e refresh imediato se autorizado) |
| AXFR ou IXFR (F15, RFCs 5936/1995/9103/9250) | transferência streaming se autorizado pela ACL da zona ([019](019-transferencias-secundarias-e-catalogo.md)); REFUSED por padrão quando não autorizado |
| Zona secundária expirada ou sem primeira cópia (F15) | SERVFAIL com EDE `Expired` ou `NotReady` |
| Versão de EDNS desconhecida | BADVERS |
| Classe diferente de IN | REFUSED |
| ANY | um único conjunto de registros do nome |

- Em respostas com vários registros `A`, `AAAA` ou `NS`, a ordem dos registros do conjunto é embaralhada aleatoriamente a cada resposta (F8).
- Em respostas assinadas com TSIG que excedem o tamanho máximo UDP, envia-se `TC=1` sem registros de resposta mantendo apenas o registro `TSIG` (RFC 8945 §5.3, F8).
- Em respostas de erro (`FORMERR`, `REFUSED`, `SERVFAIL`, `NOTIMP`, `BADVERS`), quando a consulta trouxer EDNS(0), o servidor inclui opção EDE (RFC 8914, código 15) com o código apropriado (`NotSupported`, `InvalidQueryType`, `Other`, etc.) quando aplicável (F8).
- **EDNS Zone Version (F16, RFC 9660, código 19, `D-0063`):** quando a consulta traz a opção `ZONEVERSION` vazia (`optlen == 0`) e a resposta é autoritativa para uma zona hospedada, o servidor inclui na seção `OPT` o `(label_count, type=0 SOA_SERIAL, serial uint32)` da versão servida.
- **DNS Error Reporting / Report Channel (F16, RFC 9567, código 18, `D-0063`):** desligado por padrão; quando configurado globalmente (`dns.report_channel`) ou sobrescrito por zona (`report_channel`), o servidor inclui o nome do agente de relatório na resposta quando o cliente envia a opção EDNS(0) código 18.
- **EDNS(0) Padding (F16, RFC 7830 / RFC 8467, código 12, `D-0063`):** exclusivamente sobre transportes criptografados (**DoT, DoH e DoQ**, [018](018-dot-e-doh.md)), quando a consulta inclui a opção `PADDING`, o servidor preenche a resposta com zeros até o próximo múltiplo de **468 bytes**.
- **Isolamento entre zonas locais (`confine-to-zone`, F16, `D-0063`):** desligado por padrão; configurável globalmente em `dns.confine_to_zone` e sobrescrevível por zona (`confine_to_zone`). Quando ativo para a zona da resposta, o servidor não segue `CNAME`/`DNAME` nem inclui registros na seção Additional pertencentes a outra zona hospedada no mesmo servidor.
- **Otimizações internas do motor (F16, `D-0063`):** pré-computação de ponteiro O(1) para filho curinga em cada nó de domínio e compressão de nomes O(1) indexada por ID denso de domínio (com rollback parcial atômico dos offsets quando um RRset trunca o pacote UDP).
- `RA` fica sempre desligado, e `RD` é copiado da consulta.
- As letras do nome na resposta repetem as da consulta.
- Versão do software não é revelada por consulta DNS.
- São seguidos até 8 CNAME por resposta. Em laço ou excesso, a resposta é NOERROR com o que já foi reunido.
- Glue interno à delegação que não cabe liga `TC` (RFC 9471). Uma resposta com `TC` sai sem registros, o que reduz a
  amplificação. Exceção: por TCP não há como repetir, e a referência leva todos os NS e os conjuntos de glue inteiros que
  couberem, com `TC`.
- Também são malformadas: mais de uma pergunta (RFC 9619), bytes depois do último registro e nome com mais de 127
  ponteiros de compressão, OPT cujo dono não é a raiz escrita por extenso (RFC 6891) e mensagem cuja leitura passa do
  limite de trabalho, proporcional ao tamanho. O valor do limite está em `docs/dns.md`.
- Uma consulta (QUERY) cujo cabeçalho anuncia mais registros do que uma consulta leva é FORMERR sem leitura do corpo. Até
  um registro na seção de autoridade é aceito, por causa do IXFR (RFC 1995, autorizado pela ACL da zona ou `REFUSED` por padrão).

### Tamanho e transporte

- UDP: até 1232 bytes, ou o valor anunciado pelo cliente, se menor. Sem EDNS(0), até 512 bytes.
- Resposta que não cabe: `TC` ligado, para o cliente repetir por TCP.
- TCP: várias consultas por conexão, respostas fora de ordem permitidas, encerramento após 10 s sem uso, no máximo
  1000 conexões no total e 50 por origem. A origem é um endereço IPv4 ou uma rede IPv6 /56. No limite total, sai a
  conexão há mais tempo sem uso. Os buffers de todas as conexões somam até 8 MB, e cada uma tem até 16 consultas
  pendentes. Uma conexão conta nos limites até o sistema operacional não guardar mais nada dela: fechar não deixa
  resposta não lida fora das contas. Ficam fora só os registros sem dados que o sistema guarda de conexões encerradas:
  10 s se o cliente não fecha o seu lado, 60 s (TIME-WAIT) se fecha.
- Mensagem UDP acima de 1232 bytes, ou malformada em TCP, recebe FORMERR; em TCP, a conexão é encerrada.
- `0.0.0.0` e `[::]` valem só para a própria família; sem endereço, como em `:53`, valem as duas.
- **Plano de dados e sockets Linux (F16, `D-0063`, 100% Go puro):**
  - Múltiplos sockets UDP por CPU via `SO_REUSEPORT` (configurável) e leitura/escrita em lote (`recvmmsg`/`sendmmsg` via `x/net` ou syscall pura) com compactação O(1) de descartes (`swap_drop`).
  - Desabilitação de Path MTU Discovery em UDP (`IP_PMTUDISC_OMIT`, com fallback `IP_PMTUDISC_DONT` em IPv4; `IPV6_USE_MIN_MTU` em IPv6) contra fragmentação forjada.
  - Opções configuráveis de produção: `IP_FREEBIND` (anycast/VIPs), `SO_RCVBUF`/`SO_SNDBUF`, `TCP_FASTOPEN` e escrita coalescida `writev` (`net.Buffers`) para prefixo de 2 bytes + payload em TCP/DoT.
  - **Resiliência TCP sob carga:** quando as conexões TCP ativas ultrapassam 50% do teto (`1000`), o idle timeout de novas conexões cai adaptativamente (ex.: de 10 s para 500 ms); em erros `EMFILE`/`ENFILE`, o loop de `accept` aplica pausa breve (`slowaccept`) para evitar spin de CPU e exaustão de descritores.

### Proteção contra abuso

- Limite de respostas iguais por rede de origem (IPv4 /24, IPv6 /56): 20 por segundo. Acima disso, metade é
  descartada e metade volta com `TC`, para que um cliente legítimo tente por TCP.
- Limite das respostas UDP por rede de origem, sem olhar o nome: 200 por segundo, com o mesmo tratamento acima disso. Conta
  só o que passou pelo limite anterior, para que a inundação de um nome não gaste a cota dos outros. Sem ele, quem conhece
  muitos nomes soma tráfego contra uma vítima.
- **RRL semântico e anti-flood de logs (F16, `D-0063`):** classifica respostas por categoria (`nxdomain`, `error`, `referral`, `any`, `rrsig`, `wildcard`, `nodata`, `dnskey`, `positive`), agregando `nxdomain`, `error` e `nodata` no apex da zona (mitigando ataques *water torture* de subdomínios aleatórios), utiliza média exponencial suavizada para suavizar rajadas e emite log de serviço apenas nas transições `block` e `unblock`, limitado globalmente por token bucket (rajada de 16 eventos e taxa sustentada de 2/s por limitador, reportando transições suprimidas no campo `not_logged`) para que enxurradas UDP de origens forjadas não saturem `service.log` nem rotacionem registros `security` ([014](014-logs-e-metricas.md), `D-0053`).
- Redes podem ser isentas dos dois limites na configuração.
- Consultas com `QR` ligado são descartadas, para evitar ciclos entre servidores.

### Validação de zonas

- Toda zona tem um SOA e ao menos um NS na raiz.
- CNAME não convive com outro tipo no mesmo nome, e não é aceito na raiz da zona.
- Nome completo de até 255 bytes; cada parte, até 63.
- TTL de 0 a 2147483647; padrão 3600.
- Um conjunto de registros ocupa no máximo 32 KB, somando por registro o nome, 10 bytes e os dados, sem compressão.
- CNAME e SOA têm um único registro por conjunto.
- SVCB e HTTPS no modo alias (prioridade 0) não têm parâmetros. Em `ech`, só os comprimentos são conferidos.
- Alvos de MX, NS e SRV não podem ser CNAME da mesma zona.
- NS em nome com curinga é recusado (RFC 4592, 4.2; D-0053).

## Interfaces e contratos

- `internal/dns` expõe: ler e escrever mensagens, ler e escrever cada tipo em texto e em binário.
- O formato de texto dos registros segue a RFC 1035 e as RFCs de cada tipo. É o mesmo usado na API e na interface.
- Nos dados de um registro, um nome sem ponto final é relativo à zona, e `@` é a própria zona.
- Ponto e vírgula fora de aspas é recusado, e não tratado como comentário, para não cortar um valor em silêncio.

## Dados

Zonas em memória, mantidas por [007](007-armazenamento.md). Contagens e registro de consultas em
[014](014-logs-e-metricas.md).

## Critérios de aceite

- [ ] Para um conjunto de zonas de teste, as respostas equivalem às de pelo menos dois servidores autoritativos
      independentes; cada diferença aceita está documentada com o motivo.
- [ ] Cada linha da tabela de respostas tem teste.
- [ ] Ler, escrever e ler de novo qualquer mensagem válida dá o mesmo resultado.
- [ ] Fuzzing de 1 hora nas funções de leitura não causa falha nem consumo de memória sem limite.
- [ ] Teste de carga cumpre RNF-01 na máquina de referência.

## Fora de escopo

- DNS Cookies, NSID e tipos declarados obsoletos por RFC (D-0054).

## Decisões relacionadas

D-0003, D-0004, D-0005, D-0024, D-0032, D-0043, D-0054, D-0056, D-0060, D-0061, D-0062, D-0063, D-0069, D-0072
