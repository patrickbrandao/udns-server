# 006 — DNSSEC

Status: aprovada
Depende de: 005, 007

## Contexto

Todos os servidores aceitam edições e precisam responder com assinaturas válidas, mesmo isolados. Por isso cada um
assina as próprias respostas com a mesma chave da zona.

## Requisitos

- RF-01: atender às RFCs 4033, 4034, 4035, 5155, 5702, 6605, 6781, 6840, 7583, 8080, 4509, 8624 e 9276 (F2 e F12, `D-0059`).
- RF-02: ativar, desativar e trocar a chave de uma zona (inclusive troca de algoritmo) com processo guiado e janelas formais RFC 6781 / RFC 7583.
- RF-03: renovar assinaturas sem ação humana, inclusive em servidor isolado.
- RF-04: usar NSEC3 por padrão e NSEC por opção da zona.
- RNF-01: uma edição em zona assinada cumpre a meta de propagação.

## Comportamento

### Chaves

- Uma chave por zona (CSK, `D-0014`), gerada no servidor em que o administrador ativa o DNSSEC (ou inicia a troca) com gerador criptográfico e sincronizada.
- Guardada cifrada no banco (`master.key`, `D-0035`). Nunca aparece em logs, no histórico nem em listagens (`GET`). A partir da F20 ([020](020-gestao-de-chaves-privadas.md), `D-0071`), chaves privadas DNSSEC podem ser importadas (PEM/BIND) e exportadas exclusivamente por operação dedicada protegida (reautenticação recente na sessão ou token com flag opt-in `export_private_keys: true`, e `mcp.key_management: full` no MCP), sempre registradas em auditoria `security`.
- **Algoritmos suportados (F12, `D-0059`):**

| Código | Algoritmo | RFC | Parâmetros / Biblioteca |
|---|---|---|---|
| `13` | `ECDSAP256SHA256` *(padrão)* | 6605 | P-256, stdlib Go |
| `14` | `ECDSAP384SHA384` | 6605 | P-384, stdlib Go |
| `15` | `ED25519` | 8080 | Ed25519, stdlib Go |
| `16` | `ED448` | 8080 | Ed448, `github.com/cloudflare/circl` |
| `8` | `RSASHA256` | 5702 | 2048 *(padrão)*, 3072 ou 4096 bits, stdlib Go |
| `10` | `RSASHA512` | 5702 | 2048 *(padrão)*, 3072 ou 4096 bits, stdlib Go |

- **DS gerados:** SHA-256 (tipo 2, RFC 4509) e SHA-384 (tipo 4, RFC 6605).
- **Algoritmos recusados:** todos os algoritmos obsoletos/depreciados pela RFC 8624 (`1` RSAMD5, `5` RSASHA1, `7` RSASHA1-NSEC3-SHA1) e RSA abaixo de 2048 bits são recusados.

### Assinaturas

- Validade de 14 dias, com início 1 hora no passado, para tolerar relógios diferentes.
- Renovação quando faltarem 7 dias, espalhada ao longo do tempo para não assinar tudo de uma vez.
- São geradas antes da consulta, na edição ou na renovação; a consulta só lê o resultado — **exceto** em zonas com síntese dinâmica (`$GENERATE` ou `Auto-PTR`, F21, [023](023-generate-dinamico-direto-e-reverso.md), `D-0072`), onde registros explícitos permanecem pré-assinados enquanto respostas sintetizadas e provas negativas usam assinatura *on-the-fly* com Minimally Covering NSEC (RFC 4470) protegida por cache LRU e limitador dedicado de taxa de CPU.
- Não são sincronizadas: cada servidor gera as próprias.

### Negação

- NSEC3 com SHA-1 (único algoritmo definido), zero iterações, sem salt e sem opt-out.
- TTL de NSEC e NSEC3: o menor entre o TTL do SOA e o `minimum` (RFC 9077).
- Ativar NSEC3 em zona sob `ip6.arpa` gera um aviso que sugere NSEC, pelo consumo de memória (D-0053).
- Trocar entre NSEC3 e NSEC refaz a zona inteira e só entra em uso quando estiver completa.
- **Pré-compilação incremental de cobertura NSEC3 (F16, `D-0063`):** em edições pontuais de zonas já assinadas com NSEC3, o motor atualiza apenas os registros NSEC3 e os ponteiros de cobertura nos intervalos de hash afetados, reduzindo a latência de edição/propagação sem recomputar toda a cadeia.

### Estados da zona

| Estado | O que acontece | Próximo passo |
|---|---|---|
| Sem DNSSEC | respostas sem assinatura | administrador ativa |
| Assinada, sem DS | zona assinada; a tela mostra o DS para o registrador | administrador confirma que publicou o DS |
| Ativa | funcionamento normal | — |
| Trocando a chave | passos abaixo | — |
| Desativando | aguarda a retirada do DS e o fim do TTL dele, somado ao do DNSKEY | remove assinaturas e chave |

### Troca de chave e temporização formal (RFC 6781 / RFC 7583, F12)

Mantendo o modelo de chave única por zona (CSK, `D-0014`), a temporização segue formalmente as janelas da **RFC 6781** e **RFC 7583**, incorporando o atraso de propagação do grupo P2P (`D_prop`, mínimo 60 s):

#### Troca de mesmo algoritmo (CSK Double-Signature)
1. O administrador inicia a troca (opcionalmente escolhendo novo tamanho de chave RSA se aplicável). A nova chave é publicada no `DNSKEY`, e a zona passa a ser assinada pelas duas chaves.
2. O sistema espera `I_pub = max(TTL_max, TTL_DNSKEY) + D_prop`, considerando o tempo residual de conjuntos alterados antes, e só então mostra o novo DS (SHA-256 e SHA-384).
3. O administrador troca o DS no registrador e confirma.
4. O sistema espera `I_ret = TTL_DS + D_prop`, usando o TTL do DS informado pelo administrador (padrão de 24 horas).
5. A chave antiga e as assinaturas dela são removidas.

#### Troca de algoritmo (*Algorithm Rollover* conservador — RFC 6781 §4.1.4, F12)
Quando a nova chave utiliza algoritmo diferente da chave atual, o sistema executa o procedimento conservador para manter validação contínua em resolvedores estritos (coordenado em grupo P2P sobre a view padrão e todas as views nomeadas da zona):
1. **Pré-assinatura:** gera a nova chave e assina toda a zona (RRsets + `NSEC`/`NSEC3`) também com o novo algoritmo, **ainda sem publicar a nova `DNSKEY`**, aguardando `I_sig = TTL_max + D_prop` com a assinatura ativa em todas as views (padrão e nomeadas) neste servidor e em todos os pares do grupo (`Served`).
2. **Publicação da `DNSKEY`:** publica a nova `DNSKEY` junto com a antiga (com o conjunto `DNSKEY` assinado por ambas) e aguarda `I_pub = TTL_DNSKEY + D_prop` com a nova `DNSKEY` efetivamente publicada no conjunto `DNSKEY` servido em todas as views neste servidor e em todos os pares (`Published`) antes de exibir o novo DS e liberar `confirm-ds`. Uma vez concluído o passo 1 e iniciada a publicação da nova `DNSKEY` (trava persistida localmente), o servidor nunca regride ao passo 1 nem retira a nova `DNSKEY` publicada — mesmo após reinício em grupo P2P (enquanto `Served`/`Published` dos pares recomeçam em memória) ou aumento posterior do TTL máximo lembrado da zona —, mantendo ambas as `DNSKEY` publicadas até concluir o passo 2/3 ou até cancelamento explícito.
3. **Troca de DS:** o administrador atualiza o DS no registrador e confirma; o sistema aguarda `I_ret = TTL_DS + D_prop`.
4. **Retirada da `DNSKEY` antiga:** remove a `DNSKEY` antiga mantendo as assinaturas do algoritmo antigo por `TTL_DNSKEY + D_prop` após a retirada efetiva da `DNSKEY` antiga em todas as views neste servidor e em todos os pares já sincronizados com a remoção do DS (`Unpublished`, pausando durante desconexões).
5. **Limpeza final:** remove as assinaturas do algoritmo antigo e apaga a chave antiga (`FinishDNSSEC`) somente quando todas as views de todos os pares tiverem cumprido a retirada acima.

Em grupo P2P durante atualização gradual (`D-0034`), se algum par ativo rodar versão minor anterior que ainda não informe o campo aditivo `published` em `have` ([008](008-sincronizacao.md)), as transições 2→3 e 4→5 (incluindo retirada e limpeza final de chave reserva de algoritmo diferente em estado ativo ou marcada `DSRemoved`) permanecem bloqueadas com aviso operacional até que todos os pares sejam atualizados.

O sistema não avança de passo sem as esperas. O processo pode ser cancelado até o passo 3 (antes da confirmação do novo DS).
Ao cancelar uma troca de algoritmo (ou diante de chave reserva de algoritmo diferente em conflito P2P), a invariante da RFC 4035 §2.2 é preservada em todos os estados e entre todos os nós do grupo: em servidor isolado, cancelar antes de exibir o novo DS (passos 1 e 2) nunca publica a `DNSKEY` (passo 1) ou a retira imediatamente (passo 2), mantendo suas assinaturas pela janela travada `TTL_DNSKEY + D_prop` contada após a retirada em todas as views; já no passo 3 (DS já exibido) ou em grupo P2P para nós que já publicaram a `DNSKEY` (pois a exibição do DS é local), a `DNSKEY` e as assinaturas permanecem durante a janela de TTL do DS (`max(24h, TTL_DS)`) e só então executam a retirada em duas fases (`DNSKEY` retirada primeiro, assinaturas mantidas por `TTL_DNSKEY + D_prop` travado). Em grupo P2P, nós que ainda não publicaram a chave cancelada (inclusive no passo 1, por atraso entre peers ou ao ingressar via snapshot/`reset-group`) nunca a publicam em `DNSKEY`, mas retêm suas assinaturas por `max(24h, TTL_DS) + TTL_DNSKEY + D_prop` para cobrir qualquer peer ainda em Fase A; além disso, a remoção definitiva (`FinishDNSSEC`) de uma chave reserva de algoritmo diferente em estado ativo exige que todos os pares ativos já sincronizados com o plano/cancelamento tenham mantido essa chave fora do conjunto `DNSKEY` em todas as views (padrão e nomeadas) por pelo menos `TTL_DNSKEY + D_prop` (`Unpublished`). Ao marcar chaves como `DSRemoved` em `confirm-ds` ou `confirm-ds-removed`, chaves reserva de algoritmo diferente que não estejam publicadas em `DNSKEY` recebem marcação replicada `from_spare` (impedindo republicação sem pré-assinatura em novos nós ou após `reset-group` e reinícios, sem afetar chaves de mesmo algoritmo, chaves em Fase A publicada nem trocas normais) e só recebem marcação replicada `withdrawn` após o término completo da Fase B (`TTL_DNSKEY + D_prop`) — e, em grupo P2P, também da Fase A (`max(24h, TTL_DS)`).
Na recuperação de chave privada permanentemente perdida (`lost_private: true` em `confirm-ds` ou `confirm-ds-removed`), somente as chaves cuja parte privada está sendo descartada (ou já foi definitivamente removida) recebem marcação replicada `withdrawn` em `DSRemoved` — preservando intactas chaves reserva de Fase A cuja própria parte privada ainda exista — e são retiradas ao fim de `wait_ds_ttl` (`TTL_DS + D_prop`) sem exigir `wait_alg_retire` nem janela de retirada de assinaturas, pois nenhum servidor consegue mais assinar com elas; da mesma forma, chaves já gravadas em disco com `DSRemoved` e parte privada ausente em definitivo (`PrivateLost`) são destravadas automaticamente após `wait_ds_ttl`.
A desativação também pode, até a confirmação de que o DS foi retirado.

Desde que o DS é mostrado, ele conta como publicado: se a zona não puder ser assinada, responde SERVFAIL, e nunca sem assinatura. Em zona
com DNSSEC, TTL acima de 4 dias é servido como 4 dias, com aviso (D-0053).

As esperas contam só o tempo com o servidor ligado, a partir de quando as respostas dele mudaram, e o relógio do sistema não as encurta. Em zona assinada à parte, contam do fim
da assinatura.

### Memória

Antes de assinar, o servidor estima a memória. Ativação, troca ou edição que não cabe é recusada com o motivo. Na partida, a zona que
não cabe fica sem responder (SERVFAIL), com aviso, e as outras seguem (D-0053). Na F17 (`D-0064`), essa mesma estimativa é exposta na CLI via `udns-server zone mem` ([016](016-configuracao-e-cli.md)) e na métrica `udns_zone_memory_bytes` ([014](014-logs-e-metricas.md)).

### Higiene de chaves em memória (F17, `D-0064`)

Buffers `[]byte` temporários contendo material de chave privada DNSSEC (geração, decifragem e assinatura) são zerados explicitamente (`clear()`) imediatamente após o uso.

## Interfaces e contratos

Ações de ativar, confirmar DS, trocar e desativar na API ([009](009-api-http.md)), só para administradores.

## Dados

Chaves por zona, com algoritmo, estado e datas. A chave substituída é apagada ao fim da troca
([004](004-dados-e-retencao.md)).

## Critérios de aceite

- [ ] Ferramentas de validação independentes aprovam dados, NXDOMAIN, ausência de dados, curingas e delegações,
      com NSEC3 e com NSEC, para todos os algoritmos suportados (`8`, `10`, `13`, `14`, `15` e `16`).
- [ ] Um teste com relógio simulado mantém uma zona válida por 60 dias em servidor isolado.
- [ ] Um resolvedor validador acompanha toda a troca de chave (mesmo algoritmo e *Algorithm Rollover* RFC 6781 §4.1.4) sem nenhuma falha de validação.
- [ ] Algoritmos obsoletos (RFC 8624) e RSA < 2048 bits são recusados.
- [ ] Nenhuma chave privada aparece em API, MCP, logs ou backup sem cifra.

## Fora de escopo

- Chaves separadas (KSK e ZSK), troca automática de chaves e publicação automática do DS (`D-0014`).
- Revogação de KSK / trust anchor via bit `REVOKE` da **RFC 5011** (explicitamente descartada em `D-0059`, por não se aplicar a domínios delegados por DS).
- Algoritmos obsoletos pela RFC 8624 (`RSAMD5`, `RSASHA1`, `RSASHA1-NSEC3-SHA1`).

## Decisões relacionadas

D-0013, D-0014, D-0015 (substituída por D-0059), D-0016 (emendada por D-0072), D-0035, D-0054, D-0057 (reaberta por D-0072), D-0059, D-0063, D-0064, D-0068, D-0069, D-0071, D-0072

### Interação com recursos pós-F7 (F8–F15)

- **DNAME (F8):** o registro `DNAME` é assinado normalmente com `RRSIG`; o `CNAME` sintetizado na consulta não recebe `RRSIG` próprio (RFC 6672 §5.3).
- **ZONEMD (F8):** quando habilitado em zona assinada, o `ZONEMD` do apex é calculado sobre a zona já assinada (excluindo o próprio `ZONEMD` e seu `RRSIG`, conforme RFC 8976 §3.1) e assinado em seguida.
- **Registros desabilitados (F10):** registros ou conjuntos marcados como `disabled` são omitidos da zona antes da assinatura e da cadeia NSEC/NSEC3.
- **Weighted Round Robin (F11):** cada candidato/pool de resposta ponderada é pré-assinado na carga/edição da zona, mantendo a regra de zero assinatura na consulta.
- **Auto-PTR dinâmico (F11) e `$GENERATE` dinâmico (F21, [023](023-generate-dinamico-direto-e-reverso.md), `D-0072`):** a partir da F21 (reabrindo `D-0057`), zonas com `$GENERATE` ou `Auto-PTR` dinâmico e DNSSEC ativo operam em modo híbrido: registros explícitos seguem pré-assinados, enquanto registros sintetizados e provas de inexistência usam assinatura *on-the-fly* com **Minimally Covering NSEC (RFC 4470 — White Lies)**, cache LRU limitado em memória (`dnssec.dynamic_cache_size`), limitador dedicado de assinaturas por segundo contra *water torture* e zeragem explícita da chave privada (`PrivateKey.Clear()`) ao desativar/trocar/encerrar.
- **Grupos de registros (F18, [021](021-grupos-de-registros.md), `D-0069`):** os registros herdados/mesclados de grupos são compilados no snapshot imutável da zona e pré-assinados junto com os demais registros antes de entrar em resposta; editar um grupo re-assina automaticamente as zonas assinadas vinculadas.
- **Zonas Secondary (F15, [019](019-transferencias-secundarias-e-catalogo.md)):** zonas Secondary não possuem CSK local e não são assinadas por este servidor; os registros DNSSEC transferidos do Primary externo são servidos fielmente.
