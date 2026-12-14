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
| EDNS(0) | 6891 |
| TCP | 7766, 9210 |
| Tamanho de UDP | 9715 |
| ANY | 8482 |
| Registros | 3596 (AAAA), 2782 (SRV), 8659 (CAA), 6698 (TLSA), 4255 e 6594 (SSHFP), 9460 e 9848 (SVCB e HTTPS) |
| DNS reverso | 1035, 3596, 2317 |
| DNSSEC | ver [006](006-dnssec.md) |
| TSIG e DNS UPDATE | ver [013](013-acme-e-dns-update.md) |
| DoT e DoH | ver [018](018-dot-e-doh.md) |

De cada RFC vale só o que se aplica a um servidor autoritativo. Transferência de zona não se aplica (D-0003).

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
| Zona não hospedada | REFUSED |
| Servidor sem a primeira cópia completa | SERVFAIL |
| Zona que pode ter DS publicado e ainda não está assinada neste servidor | SERVFAIL, para o resolvedor tentar outro servidor |
| Consulta malformada | FORMERR, quando o cabeçalho for legível; senão, descartada |
| Operação não suportada, inclusive NOTIFY | NOTIMP |
| AXFR ou IXFR | REFUSED |
| Versão de EDNS desconhecida | BADVERS |
| Classe diferente de IN | REFUSED |
| ANY | um único conjunto de registros do nome |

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
  um registro na seção de autoridade é aceito, por causa do IXFR, que recebe REFUSED.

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

### Proteção contra abuso

- Limite de respostas iguais por rede de origem (IPv4 /24, IPv6 /56): 20 por segundo. Acima disso, metade é
  descartada e metade volta com `TC`, para que um cliente legítimo tente por TCP.
- Limite das respostas UDP por rede de origem, sem olhar o nome: 200 por segundo, com o mesmo tratamento acima disso. Conta
  só o que passou pelo limite anterior, para que a inundação de um nome não gaste a cota dos outros. Sem ele, quem conhece
  muitos nomes soma tráfego contra uma vítima.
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

- DNS Cookies, NSID, Client Subnet, DNAME e tipos fora de D-0045.
- AXFR, IXFR e NOTIFY.

## Decisões relacionadas

D-0003, D-0004, D-0005, D-0024, D-0032, D-0043, D-0045
