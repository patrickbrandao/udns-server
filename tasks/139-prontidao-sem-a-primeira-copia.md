---
id: "139"
status: aberta
responsavel:
reservada-em:
papel: api
fase: F2
spec: specs/014-logs-e-metricas.md
depende-de: []
arquivos: [cmd/udns-server/, internal/config/, internal/metrics/, internal/log/, docs/dns.md, docs/storage.md, docs/metrics.md, docs/cli.md, docs/logging.md, CHANGELOG.md]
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

## Critérios de aceite

- [ ] Teste com o processo inteiro: pasta vazia e `sync.peers` dão SERVFAIL, 503 e métrica 0, e ao sinalizar o fim da cópia, tudo muda junto.
- [ ] Cada regra dos itens 1 e 2, desfeita, reprova.
- [ ] Definition of Done (specs/002) atendida
