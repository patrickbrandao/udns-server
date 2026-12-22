# D-0027 — Binário e imagem Docker, em Linux

Status: aceita
Data: 2026-12-11

## Contexto

O software será instalado por terceiros em ambientes variados.

## Decisão

Entrega em binário com unidade systemd e em imagem Docker feita do mesmo binário, publicada no Docker Hub em `tmsoftbrasil/udns-server` (com tag da versão e `:latest`, atualizado em 2026-12-22 a pedido do usuário; anteriormente `ghcr.io/patrickbrandao/udns-server`). Produção em Linux amd64 e arm64; macOS só para desenvolvimento.

## Motivo

Cobre servidores simples e contêineres sem multiplicar formatos.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Só binário, ou só imagem: deixaria parte dos usuários sem formato pronto.
- Pacotes .deb e .rpm: mais trabalho a cada versão.
- Só amd64: deixaria de fora servidores ARM.
- FreeBSD: exigiria testes em outro sistema.

## Consequências

- Cada versão é testada nas duas arquiteturas.
