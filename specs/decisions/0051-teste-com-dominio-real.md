# D-0051 — Teste com domínio real a cada versão, a partir da 0.1.0

Status: aceita
Data: 2026-12-11

## Contexto

D-0007 valida o MVP só por testes automatizados. O usuário delegou dois domínios de teste a dois servidores e pediu
que cada versão, a partir da 0.1.0, seja instalada e testada neles.

## Decisão

A partir da 0.1.0, cada versão publicada é instalada em dois servidores de teste do usuário, um com binário e systemd,
sem proxy, e outro com a imagem Docker atrás de um proxy reverso, formando um grupo. O teste cobre instalação,
autoridade por UDP e TCP em IPv4 e IPv6, sincronização, DNSSEC, interface, API, MCP, certificado por ACME, ACME DNS-01,
backup, logs, métricas, views, DoT, DoH e verificação por ferramentas externas. Todo defeito encontrado vira tarefa,
e o teste é repetido depois da correção.

## Motivo

A pedido do usuário: provar o servidor exposto à internet, além dos testes automatizados.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Usar outros servidores ou domínios do usuário: só os dois servidores e os dois domínios de teste estão autorizados.
- Publicar o DS nas zonas pai pelo agente: só o usuário pode; os DS ficam em `tasks/PENDENCIAS.md`.

## Consequências

- D-0007 não muda: o critério de pronto do MVP continua sendo os testes automatizados. O teste real é uma etapa a
  mais, depois da publicação.
- Hostnames, IPs e anotações dos servidores ficam em `tmp/teste-real/`, fora do Git. O repositório usa nomes
  reservados, como `example.net`.
- Segredos do teste são gerados nos próprios servidores e nunca entram no repositório.
- Nenhuma versão vai aos servidores de teste com falha de segurança conhecida e aberta.
- Teste que os servidores não permitem (porta bloqueada, IPv6 ausente) fica registrado como pendente, com o motivo.
