---
id: "139"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/014-logs-e-metricas.md
depende-de: ["129"]
arquivos: [cmd/udns-server/, internal/config/, internal/metrics/, internal/log/, internal/api/, deploy/dev/docker-compose.yml, deploy/dev/README.md, docs/accounts.md, docs/api.md, docs/dns.md, docs/storage.md, docs/metrics.md, docs/cli.md, docs/logging.md, docs/README.md, CHANGELOG.md]
---

# Prontidão sem a primeira cópia — achados da revisão da 112 e da 118

## O que fazer

1. **Média:** um servidor com `sync.peers`, sem dados e sem `sync.new_group`, ainda à espera da primeira cópia, diz que está pronto e responde REFUSED.
   `cmd/udns-server/serve.go:225` chama `SetReady(true)` sem condição, e `Zones()` nunca devolve `nil`. Enquanto espera, ele responde SERVFAIL (specs/005 e 008),
   `/readyz` dá 503, `udns_ready` vale 0, e `healthcheck` falha do modo que a specs/016 define. `/healthz` segue 200. Deixar um ponto único que a sincronização,
   na F3, chama ao terminar a primeira cópia.
2. **Média, só teste:** tirar `startWatchdog` de `run` (`serve.go:240-241`) passa em todos os testes. Criar um com uma escuta que ignora o `ctx` e `shutdownLimit` curto.
3. **Baixa, documentação que não é verdade:**
   - `docs/storage.md:6-7`: a API já existe em `serve`;
   - `docs/metrics.md:135`: as métricas de assinaturas já existem;
   - `docs/dns.md:169`: ao parar, o prazo dos clientes é de 2 s, e não 10 s;
   - `docs/cli.md`: falta, na ordem da partida, a assinatura das zonas, que mantém `/readyz` em 503; e a falha de destino de log cita o caminho e não a chave. Corrigir
     a mensagem para citar a chave, como as outras, e manter o caminho se ele ajudar, conforme `docs/logging.md`.
4. **Da revisão da 135:**
   - **média, só teste:** em `listHistory` (`internal/api/history.go`), parar no primeiro lote invisível em vez de pular passa em todos os testes, e esconderia do editor o
     histórico anterior a um lote tardio da zona antiga. Testar com `Apply` de lotes acima do piso, alternando a zona antiga e a nova, e paginar como editor;
   - baixa: sem teste para a NFC antes da minúscula em `admin.username` (`internal/config/schema.go`, `checkUsername`);
   - baixa: `docs/accounts.md:155-156` diz que o token só de ACME precisa pedir os conjuntos por nome e tipo, e que só vê que a zona existe. Ele lista os que alcança, e vê a
     contagem de conjuntos, o serial e o estado do DNSSEC;
   - baixa: falta, na tabela de limites de `docs/api.md`, o prazo de escrita de 60 s.
5. **Baixa, textos que deixaram de valer com a 129:** no `CHANGELOG.md`, na parte ainda não publicada, "The binary does not have the interface yet"; em `docs/README.md`,
   "There is nothing to install yet". Corrigir os dois, e só eles, fora da regra de só acrescentar.

6. No grupo de desenvolvimento, manter as três instâncias prontas durante a F2, com a configuração temporária
   da [spec 003](../specs/003-infraestrutura-e-operacao.md). Documentar a limitação e verificar com `make containers`.

## Critérios de aceite

- [ ] Teste com o processo inteiro: pasta vazia e `sync.peers` dão SERVFAIL, 503 e métrica 0, e ao sinalizar o fim da cópia, tudo muda junto.
- [ ] Cada regra dos itens 1, 2 e 4, desfeita, reprova.
- [ ] Definition of Done (specs/002) atendida
