---
id: "137"
status: em-andamento
responsavel: dns
reservada-em: 2026-12-15
papel: dns
fase: F2
spec: specs/006-dnssec.md
depende-de: ["134"]
arquivos: [internal/server/, internal/dns/, internal/dnssec/, internal/store/waits.go, internal/store/dnssec.go, internal/store/migrations/, internal/api/dnssec.go, docs/dnssec.md, docs/dns.md, docs/storage.md, CHANGELOG.md]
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
