# D-0063 — Protocolo EDNS estendido, plano de dados Linux, RRL semântico e refinamentos de XFR

Status: aceita
Data: 2026-12-24

## Contexto

A análise comparativa contra o NLnet Labs NSD identificou RFCs recentes de DNS autoritativo, técnicas de rede e plano de dados em Go puro, evoluções do RRL/motor interno e refinamentos operacionais de transferências Primary/Secondary ([019](../019-transferencias-secundarias-e-catalogo.md), cuja entrega base já saiu na F15 `0.11.0`/`0.11.1`) que aumentam desempenho, segurança e interoperabilidade sem conflitar com nenhuma decisão travada (`D-0000`–`D-0062`). Em entrevista (2026-12-24), o usuário selecionou o conjunto de recursos e decidiu entregá-lo na fase **F16** (`0.12.0`), junto com os refinamentos da spec `019`.

## Decisão

1. **Refinamentos de Primary/Secondary em [019](../019-transferencias-secundarias-e-catalogo.md) (entregues na F16, pós-`0.11.1`):**
   - Suportar limites configuráveis `[min, max]` para os timers SOA (`refresh`, `retry`, `expire`) com jitter `[90%, 100%]` em zonas Secondary (evitando *thundering herd* e SOAs extremos).
   - Manter cache negativo em memória para fallback **IXFR→AXFR** (evitando retentativas repetidas de IXFR contra primários que só suportam AXFR) e suportar **pipelining/multiplexação** de múltiplas transferências na mesma conexão XoT.
2. **Protocolo DNS e RFCs recentes na F16 ([005](../005-protocolo-dns.md), [018](../018-dot-e-doh.md)):**
   - **EDNS Zone Version (RFC 9660, código 19):** retorna o serial SOA atual da zona na resposta EDNS(0).
   - **DNS Error Reporting / Report Channel (RFC 9567, código 18):** opt-in global no YAML com sobrescrita opcional por zona (sincronizada no banco/API), desligado por padrão.
   - **EDNS(0) Padding (RFC 7830 / RFC 8467, código 12):** preenchimento em múltiplos de 468 bytes exclusivamente em transportes criptografados (**DoT, DoH e DoQ**) quando solicitado pelo cliente.
   - **Novos RRtypes 2024–2025 e SvcParams IANA:** suporte nativo a `DSYNC` (66, RFC 9859), `HHIT` (67) / `BRID` (68, RFC 9886), `NXNAME` (128, RFC 9824 em bitmaps NSEC) e SvcParams `dohpath`, `ohttp`, `tls-supported-groups`, `docpath`, `pvd` e `oots` em `SVCB`/`HTTPS`.
   - **Isolamento entre zonas locais (`confine-to-zone`):** impede seguir `CNAME`/`DNAME` ou vazar registros Additional de outra zona hospedada no mesmo servidor; configurável globalmente no YAML com sobrescrita opcional por zona, desligado por padrão.
3. **Plano de dados, rede, RRL e motor interno na F16 (100% Go puro, sem CGO):**
   - **`SO_REUSEPORT` + batching UDP (`recvmmsg`/`sendmmsg`):** múltiplos sockets UDP por CPU no Linux com leitura/escrita em lote e compactação O(1) de descartes (`swap_drop`).
   - **Hardening de socket Linux:** desabilitar PMTU discovery em UDP (`IP_PMTUDISC_OMIT`/`DONT` em IPv4 e `IPV6_USE_MIN_MTU` em IPv6), `IP_FREEBIND` configurável para anycast/VIPs, buffers `SO_RCVBUF`/`SO_SNDBUF` configuráveis, `TCP_FASTOPEN` e escrita coalescida `writev` (`net.Buffers`) em TCP/DoT.
   - **Resiliência TCP sob sobrecarga:** idle timeout adaptativo (reduzido automaticamente acima de 50% do limite de conexões) e pausa breve de `accept` (`slowaccept`) em `EMFILE`/`ENFILE`.
   - **RRL semântico:** classificação por categoria (`nxdomain`, `error`, `referral`, `any`, `rrsig`, `wildcard`, `nodata`, `dnskey`, `positive`), agregando respostas negativas/de erro no apex da zona (mitigando *water torture*), média exponencial suavizada e log apenas na transição `block`/`unblock`.
   - **Otimizações internas do motor DNS/DNSSEC:** ponteiro O(1) para wildcard filho, compressão de nomes O(1) por ID denso com rollback atômico em truncamento UDP, e pré-compilação incremental de cobertura NSEC3 em edições.

## Motivo

Maximiza a capacidade de resposta e a resistência a ataques (fragmentação PMTU, *water torture*, slowloris TCP, rajadas UDP), mantém a conformidade de protocolo atualizada com RFCs autoritativas recentes (2024–2025) e entrega diagnóstico imediato de convergência em clusters P2P/anycast/Secondary, mantendo o binário 100% Go puro sem CGO (`D-0023`, `D-0024`, `D-0027`).

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- `multi-primary-check` em zonas Secondary (consultar todos os primários para escolher o maior serial): não selecionado na entrevista (2026-12-24).
- Autenticação mTLS (certificado de cliente) adicional em XoT além de CIDR + TSIG: não selecionado na entrevista (2026-12-24).
- Configurar `confine-to-zone` e `report-channel` apenas globalmente no YAML ou apenas por zona no banco: o usuário optou pelo modelo híbrido (padrão global no YAML + sobrescrita opcional por zona).

## Consequências

- A spec [019](../019-transferencias-secundarias-e-catalogo.md) incorpora os limites `[min, max]` + jitter de timers SOA, cache negativo IXFR→AXFR e pipelining XoT (entregues na fase **F16** `0.12.0`, pois a F15 `0.11.0`/`0.11.1` já foi publicada).
- Cria-se a fase **F16** (`0.12.0`) em [PLAN.md](../PLAN.md).
- Atualizam-se `003`, `004`, `005`, `006`, `007`, `009`, `016`, `018` e `019`.
