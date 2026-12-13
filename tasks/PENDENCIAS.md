# Pendências para o usuário

Só entram aqui itens que dependem do usuário (D-0047). Cada item diz o que falta e o que foi tentado.

| # | Item | O que falta | O que foi tentado |
|---|---|---|---|
| P-01 | Tornar o repositório público | decisão e ato do usuário (D-0049) | o repositório foi criado privado, como pedido |
| P-02 | Assinatura dos binários e da imagem (D-0034) | chave de assinatura do usuário | as versões são publicadas sem assinatura (D-0050) |
| P-03 | Integração contínua na plataforma (D-0033) | o usuário avaliar o gatilho: primeira contribuição externa ou primeira versão pública | nada: a verificação segue só local, como decidido |
| P-04 | Espaço em disco da máquina de desenvolvimento (14 a 23 GB livres de 926 GB em 2026-12-13; já interrompeu dois envios e duas revisões, e os agentes param com menos de 15 GB) | o usuário decidir se apaga o que é de outros projetos: volumes do Docker sem uso (64 GB, o maior `buildx_buildkit_traefix-builder0_state`, com 33 GB) | apagados os temporários da sessão e os caches deste projeto: 57,6 GB do cache do Go, que a versão anterior deste item dizia ser compartilhado, e 3,5 GB no Docker; de novo em 2026-12-13, cerca de 5 GB do cache de construção do Docker, só deste projeto; a tarefa 069 impede que voltem a crescer |
| P-05 | Imagem Docker no `ghcr.io` (D-0050) | permissão de escrita de pacotes: `gh auth refresh -h github.com -s write:packages` e depois `gh auth token \| docker login ghcr.io -u patrickbrandao --password-stdin` | `docker push ghcr.io/patrickbrandao/udns-server:0.0.1` em 2026-12-13: `denied`; o token do `gh` só tem `gist`, `read:org`, `repo` e `workflow`. A imagem da 0.0.1 foi construída para amd64 e arm64, só localmente |
