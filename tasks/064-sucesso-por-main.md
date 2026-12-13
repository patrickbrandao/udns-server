---
id: "064"
status: em-andamento
responsavel: agente api (opus)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: []
arquivos: [cmd/udns-server/]
---

# Comando com sucesso passando por main()

## O que fazer

Achado baixo da revisão da 062 (commit `39dfc67`), com material em `scratchpad/rev062-work/`.

Os filhos de `startChild` passaram a entrar por `runSystem`, e por `main()` só restam filhos que falham ou morrem por
sinal. Trocar o fim de `main()` (`cmd/udns-server/main.go:165`) por `if code == exitOK { code = 3 }` passa em
`make check`; antes da 062, reprovava. Acrescente testes de processo que passem por `main()`:

1. um comando curto que termina com sucesso, como `version`, com código 0, saída padrão esperada e saída de erro vazia;
2. `serve` encerrado por `SIGTERM` com código 0. Se der para o filho de `startChild` entrar por `main()` sem perder a
   identificação do próprio filho, prefira isso.

## Critérios de aceite

- [ ] A mutação acima reprova nos dois casos.
- [ ] Trocar a saída padrão pela de erro em `main()` reprova no caso do sucesso.
- [ ] A proteção da 062 contra outro servidor na mesma porta continua: `TestStartChildForeignServer` passa, e reprova sem
      ela.
- [ ] O produto não muda, e nenhuma asserção é afrouxada.
- [ ] Definition of Done (specs/002) atendida
