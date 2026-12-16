---
id: "143"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-16
papel: revisor
fase: F2
spec: specs/002-organizacao-do-trabalho.md
depende-de: ["132", "111"]
arquivos: [scripts/release.sh, scripts/check-folder.sh, test/check/, docs/development.md, CHANGELOG.md]
---

# Proteções da pasta da versão — achados da revisão da 116

Antes da 0.0.3. As linhas citadas são do commit 0cc5642.

## O que fazer

1. **Média, proteção sem teste: nome da pasta em `interface.at`** (`release.sh:168-172`). Sem a regra do nome, um registro alterado apaga uma pasta qualquer, e
   `release-leftovers` passa; tirar o `[ ! -L ]` também passa. Casos: outro nome, `..` e link.
2. **Média, proteção sem teste: ACL em Linux e membros do grupo** (`check-folder.sh:62` e `:39-41`). Tirar qualquer uma passa em todos os ambientes.
3. **Baixas:**
   - segurança: `ls` sem o `+` (BusyBox) aprova pasta com ACL que dá escrita a outro usuário, quando o grupo é o privado (`:60-64`). Na dúvida, recusar;
   - falha do `getent` aprova a pasta: o `|| return 1` só vê o fim do pipe (`:39-40`);
   - gravação de `interface.at` sem teste (`release.sh:418`): sem ela sobram 261 MB em `TMPDIR`;
   - `interface.at` sem leitura trava toda execução seguinte (`release.sh:167`);
   - quebra de linha no fim do nome é perdida, e a pasta conferida é outra (`check-folder.sh:27`).

Da revisão: rodar `release-node` e `release-shared` no macOS com o `TMPDIR` padrão do sistema, e `release-defaults` em Linux, se houver como. Nesta máquina existe um
`node_modules` na pasta pessoal do usuário, e por isso nada abaixo dela serve de `TMPDIR`: está certo, e não é para contornar.

## Critérios de aceite

- [ ] Cada regra dos itens 1 a 3, desfeita, reprova no autoteste.
- [ ] Os casos `release-*` passam em macOS e em Linux, com o que não rodou listado.
- [ ] Definition of Done (specs/002) atendida
