---
id: "126"
status: aberta
responsavel:
reservada-em:
papel: dns
fase: F2
spec: specs/006-dnssec.md
depende-de: ["125"]
arquivos: [internal/dnssec/, internal/server/, internal/store/, cmd/, openapi.yaml, internal/api/, docs/dnssec.md, docs/README.md, CHANGELOG.md]
---

# Renovação das assinaturas e troca de chave

## O que fazer

1. Renovação com 7 dias para o fim, espalhada, sem ação humana e sem outro servidor. Depois de muito tempo parado, o servidor renova antes de responder.
2. Ativar, confirmar o DS, trocar a chave, cancelar (também a desativação, até a retirada do DS), desativar: máquina de estados da specs/006, com as esperas contadas em cada servidor e sem avançar antes
   do prazo. Relógio que pula para a frente ou para trás não encurta espera nem deixa assinatura vencida.
3. Trocar entre NSEC3 e NSEC refaz a zona inteira e só troca quando estiver completa.
4. Estado, próximo passo e prazo disponíveis para a API e para as métricas.
5. O banco não confere `NotBefore`: quem chama confere. `FinishDNSSEC` é a única ação que apaga chaves, e só roda depois do prazo e com tudo recebido dos outros
   servidores do grupo (a conexão entre eles vem na F3: deixar a condição pronta e testada).
6. Passo automático no histórico: origem `server`, sem conta; acrescentar ao contrato (D-0053).
7. Chave de reserva sem uso por 30 dias é removida (specs/004), com teste de que a chave publicada nunca sai.

## Critérios de aceite

- [ ] Relógio simulado: zona válida por 60 dias em servidor isolado, sem pico de assinaturas.
- [ ] Um resolvedor validador com cache acompanha toda a troca de chave e a desativação, sem falha, com TTLs no pior caso.
- [ ] Processo reiniciado em cada passo da troca continua de onde parou.
- [ ] Definition of Done (specs/002) atendida
