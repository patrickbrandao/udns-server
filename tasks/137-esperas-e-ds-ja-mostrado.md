---
id: "137"
status: em-andamento
responsavel: dns
reservada-em: 2026-12-16
papel: dns
fase: F2
spec: specs/006-dnssec.md
depende-de: ["134"]
arquivos: [internal/server/, internal/dns/, internal/dnssec/, internal/store/waits.go, internal/store/waits_test.go, internal/store/dnssec.go, internal/store/zones.go, internal/store/sign.go, internal/store/store.go, internal/store/edit.go, internal/store/migrations/, internal/api/dnssec.go, internal/api/dnssec_test.go, test/compare/ours.go, test/compare/collect.go, scripts/licenses/rules.go, docs/dnssec.md, docs/dns.md, docs/storage.md, CHANGELOG.md]
---

# Esperas do DNSSEC e DS já mostrado — achados da revisão da 125 e da 126

Antes da 0.0.3. As linhas citadas são do commit d9fd03e.

## O que fazer

1. **Alta: resposta sem assinatura com o DS já no registrador.** `meanwhile` e `mayHaveDS` (`internal/server/signer.go:217` e `:229`) só contam a chave cujo DS foi
   confirmado. O administrador publica o DS quando o servidor o mostra e confirma horas depois. Se nesse intervalo o servidor reinicia e a zona é assinada à parte, ou
   não cabe na memória, ela responde sem assinatura, e quem valida a toma por forjada. O DS também some da tela, e a confirmação é recusada.
   - Desde que o DS foi mostrado, a chave conta como "pode ter DS", e isso fica gravado no banco. Sem assinatura, a zona responde SERVFAIL.
   - O DS já mostrado continua à vista, e a espera não recomeça por causa do reinício.
   - Vale também ao desativar com DS mostrado e nunca confirmado: cancelar e desativar passam pela retirada do DS.
   - Corrigir `docs/dns.md` e o comentário de `StateUnsigned`, que dizem o contrário.
2. **Média, três casos da mesma raiz: a espera conta o TTL antigo a partir da hora gravada no lote** (`remembered`, `internal/store/waits.go`). Ela deve partir de quando
   as respostas **deste** servidor mudaram, contando só tempo ligado. Casos que hoje encurtam a espera:
   - a edição entrou nas respostas com atraso, por assinatura à parte ou falta de memória (30 min dados, 2 h certas);
   - o relógio do sistema saltou para a frente (300 s dados, cerca de 86400 certos);
   - o lote foi feito em outro servidor e chegou dias depois.
3. **Média: com a parte privada da chave antiga perdida, o DS da nova não pode ser confirmado** (`internal/server/dnssec.go:193`), o que contraria a D-0053 (tarefa 123).
   `Signer.Change` deixa de exigir uma espera que nunca anda nesse caso. O caminho na API fica para a F3 (`tasks/ESTADO.md`).
4. **Média, só teste:** em `finishAliases` (`internal/server/respond.go:319`), tirar o `TC` quando a prova da expansão do curinga não cabe passa em todos os testes. Criar:
   CNAME de curinga que leva a outra zona, perguntado em todos os tamanhos.
5. **Baixa:** DS com TTL acima de 24 h e troca desistida: quem guardou o DS novo recusa a zona depois que a chave de reserva para de assinar
   (`internal/server/waits.go:35`). A chave de reserva assina pelo maior entre 24 h e o TTL de DS conhecido; documentar o que o servidor não tem como saber.
6. **TTL alto em zona com DNSSEC (D-0053):** TTL acima de 4 dias é servido e assinado como 4 dias, porque a assinatura poderia vencer em cache de quem não valida
   (RFC 6781, 4.4.2), e um TTL enorme digitado por engano prenderia a desativação por anos. O valor gravado não muda, e a zona mostra um aviso.
7. **Média, da revisão da 127: o DS pode aparecer antes da espera.** `secureZone` (`internal/server/dnssec.go`) lê a zona servida e o estado do DNSSEC em dois momentos. Um
   `enable` gravado entre eles devolve o DS novo, com `awaiting_ds` e `next_step` nulo. Tirar os dois da mesma fotografia. Reproduzido sem forçar: 515 de 17.713 leituras
   feitas durante 150 ativações.
8. **Baixas, da revisão da 127:**
   - com 10 chaves na zona, `allowed_actions` oferece `roll-key`, que é recusado por até 30 dias: não oferecer, dizer o motivo em `warnings` e, se couber, apagar antes a
     chave de reserva cujo DS nunca foi mostrado;
   - `wait_until` oscila até 6 segundos durante toda a espera, porque o tempo é somado a cada 5 segundos: respostas seguidas dão o mesmo instante;
   - em `wait_ds_ttl` com a espera cumprida e a zona ainda sem assinatura da chave nova, conferir se os instantes ficam nulos, e não "agora" (só lido).
9. **Baixa, só teste, da revisão da 112:** reiniciar o prazo de 10 s no começo de `discard` (`internal/server/tcp.go:221`) passa em `TestReadDeadline`. Fazer o cabeçalho
   malformado chegar aos 9 s.
10. **NS em curinga (D-0053, achado da 130):** recusar a edição que o cria ou muda (`ErrWildcardNS`, hoje só aviso, em `internal/dns/zonecheck.go`); o que já está gravado
    segue com aviso. Reproduz com `test/compare/signed/cut.test.zone`.

Da 130: rode `make validate` depois de mexer nas esperas; ela não cobre o reinício com o DS publicado e não confirmado. `make -n check-full` executa etapas: não use.

## Critérios de aceite

- [ ] Cada reprodução dos itens 1, 2, 3, 5 e 7 vira teste, que falha no código atual e passa no novo.
- [ ] Vida aleatória de uma zona, com relógio simulado também no banco, saltos do relógio, reinício com o DS publicado e não confirmado, assinatura à parte e falta de
      memória: um validador com caches de todas as idades nunca recusa a zona, e nunca recebe resposta sem assinatura com o DS publicado.
- [ ] Defeito plantado em cada regra dos itens 1 a 10 reprova.
- [ ] Banco da versão anterior é atualizado sem encurtar nenhuma espera em curso.
- [ ] Definition of Done (specs/002) atendida

## Achados da revisão da entrega revertida (`e8681d1`)

A primeira entrega (`e8681d1`) foi reprovada na revisão independente e revertida no `main` (conforme `specs/002`) por quebrar o `pre-push` com falha frequente em `TestRandomDNSSECLife/seed-1` e um `DATA RACE` real em `seed-3`. A nova implementação pode aproveitar a base de `e8681d1`, corrigindo obrigatoriamente todos os pontos abaixo:

1. **ALTO (`DATA RACE` em `internal/server/signer.go:691`):** escrita concorrente em `(*Signer).report()` entre `advance()`/`run()` e `check()` (detectado por `-race` em `TestRandomDNSSECLife/seed-3`). Serializar/proteger o estado tocado por `report()`.
2. **ALTO (`mayHaveDS` na desativação, `internal/server/signer.go:245-247` vs `internal/server/waits.go:100-103`):** `mayHaveDS` verificava só `k.DS.Lasts()`, enquanto `waitsOf` soma `max(KeyTTL, soaTTL, remSOA)`. Quando `SOA TTL` sobe ou `remSOA > KeyTTL`, `k.DS.Lasts()` vence antes de `wait_ds_ttl` e, sob OOM, a zona responde sem assinatura (`StateUnsigned`) com `Step: wait_ds_ttl` e `Left > 0` (falha reproduzida 3/5 vezes em `TestRandomDNSSECLife/seed-1`). Unificar o cálculo para que `mayHaveDS` cubra toda a duração de `wait_ds_ttl` (incluindo `soaTTL` e `remSOA`).
3. **ALTO (`SaveWaits` apaga `ttl/zone`/`ttl/soa` gravados por `recordDroppedTTLs`, `internal/store/waits.go:102-122,219-221,250-290`):** durante assinatura à parte (`after.served == before.served`), `observeServed` pulava a zona e não populava `s.ttl.zones`, fazendo `SaveWaits` apagar o `ttl/zone` gravado por `recordDroppedTTLs` no desligamento limpo ou tick de 60 s (encurtando espera de 2 h para 5 min). Sincronizar `s.ttl.zones` / preservar linhas pendentes no `SaveWaits` e cobrir com teste de reinício limpo durante assinatura à parte.
4. **MÉDIO (corrida entre `markShown` e `tend`/`count` + `save`, `internal/server/waits.go:173-309`):** `tend` lia `SecureZones()` fora de `saveMu`/`s.mu`, permitindo que `count(zones)` sobrescrevesse `s.shown = liveShown` sem uma chave recém-marcada em `markShown` e apagasse `shown/<id>` no `SaveWaits`. Proteger `s.shown` na atualização e acrescentar testes para persistência imediata sem `Shutdown` (matando a mutação de omitir `AddWait`) e para erro de gravação em `AddWait` bloqueando a exibição do DS.
5. **MÉDIO (migração `0004` usando `MAX(batch.time)` global, `internal/store/migrations/0004_dnssec_waits_and_shown.sql:24-26,51,61-63`):** um lote replicado com relógio adiantado inflava `now_ms - changed_ms` e encurtava/zerava `ttl/zone`/`ttl/soa` locais. Não usar timestamp futuro de outros servidores para decair TTL local (cobrir com teste).
6. **MÉDIO (cobertura de `untilOf`, `internal/server/waits.go:388-397` e `dnssec.go:97,110`):** ler `running()` uma só vez em `stepOf` e acrescentar teste onde `now` e `running` têm drift/jitter para matar a mutação de retornar `now().Add(left)` diretamente.
7. **BAIXO:** reforçar estabilidade determinística de `TestRandomDNSSECLife` (`-race -count=5` sem falhas intermitentes).
