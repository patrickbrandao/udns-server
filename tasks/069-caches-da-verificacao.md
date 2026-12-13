---
id: "069"
status: em-andamento
responsavel: agente revisor (opus)
reservada-em: 2026-12-13
papel: revisor
fase: F1
spec: specs/002-organizacao-do-trabalho.md
depende-de: []
arquivos: [.githooks/, Makefile, scripts/, test/check/, docs/development.md, CHANGELOG.md]
---

# A verificação enche o disco com caches, e restos da revisão da 067

## O que fazer

Medido pela sessão principal em 2026-12-13: em cerca de 28 horas, as verificações deixaram 57,6 GB em
`~/Library/Caches/go-build` (63.874 arquivos que citam o módulo deste projeto, já apagados). No mesmo período,
`$TMPDIR/node-compile-cache` cresceu cerca de 5 GB, e o volume `udns-server-check-gocache-<uid>` chegou a 3,5 GB.
Causa provável, a confirmar: a chave desses caches inclui o caminho da pasta, e o gancho (a cada commit), as worktrees
e o autoteste verificam em caminhos sempre novos.

1. Confirme a causa, medindo o que uma verificação acrescenta a cada cache na mesma pasta, em outra worktree e pelo gancho.
2. Faça o crescimento parar, sem afrouxar nenhuma etapa nem reaproveitar resultado que esconda uma falha. O que for só da
   verificação deve ficar em pasta do projeto ignorada pelo Git, com limite e descarte, e não no cache do usuário.
3. O volume do Docker também tem limite ou descarte.
4. Restos da revisão da 067, todos baixos, por mexerem nos mesmos arquivos:
   - `.githooks/pre-push:131` e `docs/development.md:420` prometem mais do que o filtro de caracteres faz: passam U+E1000 a
     U+EFFFF, U+034F, U+115F, U+180E, U+3164, U+FE00 a U+FE0F, U+FFF9 a U+FFFB, NUL e bytes soltos 0x80 a 0x9F. Trocar os
     bytes que não formam UTF-8 válido e alinhar a lista e os textos;
   - com remoto por URL, a mensagem diz `rebase on <url>/main` (`.githooks/pre-push:310` e `:313`);
   - sem prova no autoteste: conferência da origem quando não há commit a verificar (`:352`), U+061C e U+FEFF
     (`:135`, `:138`), `--no-write-fetch-head` (`:252`) e etiqueta trocada durante a verificação;
   - documentar que, em pasta com espaço no nome, só `make hooks` foi verificado.

## Critérios de aceite

- [ ] Medição antes e depois: uma segunda verificação do mesmo conteúdo, pelo gancho e em outra worktree, acrescenta no
      máximo 100 MB aos caches fora do projeto, e o total da pasta do projeto tem limite.
- [ ] O tempo do `make check` e do envio não piora mais de 20%; medido.
- [ ] Um defeito novo no código reprova mesmo com os caches cheios.
- [ ] As quatro regras sem prova reprovam quando retiradas.
- [ ] `test/check/selftest.sh` inteiro passa no commit entregue.
- [ ] Definition of Done (specs/002) atendida
