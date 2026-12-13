# Pendências para o usuário

Só entram aqui itens que dependem do usuário (D-0047). Cada item diz o que falta e o que foi tentado.

| # | Item | O que falta | O que foi tentado |
|---|---|---|---|
| P-01 | Tornar o repositório público | decisão e ato do usuário (D-0049) | o repositório foi criado privado, como pedido |
| P-02 | Assinatura dos binários e da imagem (D-0034) | chave de assinatura do usuário | as versões são publicadas sem assinatura (D-0050) |
| P-03 | Integração contínua na plataforma (D-0033) | o usuário avaliar o gatilho: primeira contribuição externa ou primeira versão pública | nada: a verificação segue só local, como decidido |
| P-04 | Disco da máquina de desenvolvimento quase cheio (9 GB livres de 926 GB em 2026-12-13) | o usuário decidir o que apagar fora do projeto: volumes do Docker sem uso (67 GB, quase todos de outros projetos) cache de compilação do Go (57 GB, compartilhado) e `node-compile-cache` na pasta temporária do usuário (4,9 GB) | apagados só os temporários da própria sessão (cerca de 8,5 GB) |
