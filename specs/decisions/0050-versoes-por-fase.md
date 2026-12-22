# D-0050 — Uma versão 0.x.x por fase, com release no GitHub

Status: aceita
Data: 2026-12-11

## Contexto

O plano só previa a versão 0.1.0, na F5. D-0034 define SemVer e publicação por tag, com binários e imagem assinados.

## Decisão

Cada fase concluída gera uma tag e uma release no GitHub, com binários Linux amd64 e arm64 e somas SHA-256:

| Marco | Versão |
|---|---|
| Fim de F0, F1, F2, F3, F4 | 0.0.1, 0.0.2, 0.0.3, 0.0.4, 0.0.5 |
| F5 (MVP) | 0.1.0 |
| F6 (views) | 0.2.0 |
| F7 (DoT e DoH) | 0.3.0 |
| Correções depois de uma versão | patch seguinte |

A versão 1.0.0 não é criada sem pedido do usuário. A imagem multi-arch (`linux/amd64` e `linux/arm64`) vai para o
Docker Hub em `tmsoftbrasil/udns-server:<versão>` e `tmsoftbrasil/udns-server:latest` (atualizado em 2026-12-22 a pedido
do usuário; anteriormente `ghcr.io/patrickbrandao/udns-server`). Enquanto o usuário não fornecer a chave de assinatura
(adiada para antes da `1.0.0`), as versões saem **sem assinatura**.

## Motivo

A pedido do usuário: cada fase deixa um artefato instalável, e o teste com domínio real usa versões publicadas.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Publicar só a partir da 0.1.0: o usuário pediu uma versão por fase.
- Esperar a chave de assinatura para publicar: o usuário mandou publicar sem assinatura e registrar a pendência.

## Consequências

- D-0034 continua valendo: SemVer e convivência com a versão vizinha. A assinatura exigida por ela fica pendente, em
  `tasks/PENDENCIAS.md`, até o usuário fornecer a chave.
- As versões 0.0.x são anteriores ao MVP e não prometem convivência entre si.
- As versões são geradas na máquina local (D-0033).
