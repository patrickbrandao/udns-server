# D-0058 — Publicação completa obrigatória a cada versão

Status: aceita
Data: 2026-12-24

## Contexto

Com o repositório público no GitHub e a imagem oficial no Docker Hub (`tmsoftbrasil/udns-server`), o ciclo de entrega
entre gerar uma versão, disponibilizar os artefatos públicos e atualizar os servidores de desenvolvimento (`vps604` e
`vps603`) precisa ser padronizado e automático, evitando divergência entre o código local, os registros públicos e o
ambiente de desenvolvimento.

## Decisão

Toda versão produzida deve executar automaticamente o procedimento de **publicação completa**, nesta ordem:

1. Enviar os commits para o branch `main` no GitHub (`git push origin main`).
2. Criar a tag `v<versão>`, gerar os binários (`linux/amd64` e `linux/arm64`) e `SHA256SUMS` e publicar a release no
   GitHub marcada como `latest`.
3. Construir e publicar a imagem Docker multi-arch (`linux/amd64` e `linux/arm64`) no Docker Hub com as tags
   `tmsoftbrasil/udns-server:<versão>` e `tmsoftbrasil/udns-server:latest`.
4. Depois da publicação no GitHub e no Docker Hub, aplicar a versão nos servidores de desenvolvimento (`vps604` via
   binário da release com verificação `SHA256SUMS`, e `vps603` via imagem do Docker Hub), um servidor por vez
   (rolling upgrade), validando saúde, DNSSEC e sincronização.

## Motivo

Garante que toda versão produzida fique imediatamente disponível no GitHub (`main` e release `latest`) e no Docker Hub
(`:<versão>` e `:latest`), e que os servidores de desenvolvimento validem exatamente os artefatos públicos que os
operadores finais consomem.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Implantar artefatos locais (`-dev`) nos servidores de desenvolvimento sem publicar no GitHub e no Docker Hub: cria
  divergência entre o que roda em desenvolvimento e o que está publicado para os usuários.
- Publicar apenas a tag versionada sem atualizar `latest` na release do GitHub ou no Docker Hub: obriga atualização
  manual posterior de referências `latest`.

## Consequências

- O procedimento **publicação completa** passa a ser o fluxo padrão obrigatório para toda versão produzida em
  `specs/003-infraestrutura-e-operacao.md`.
- Os servidores de desenvolvimento (`vps604` e `vps603`) passam a refletir sempre a última versão publicada
  publicamente.
