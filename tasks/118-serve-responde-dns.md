---
id: "118"
status: em-andamento
responsavel: api
reservada-em: 2026-12-14
papel: api
fase: F2
spec: specs/005-protocolo-dns.md
depende-de: []
arquivos: [cmd/, internal/metrics/, deploy/, docs/, CHANGELOG.md]
---

# `serve` abre o banco e responde DNS

## O que fazer

1. `serve` abre o banco (`store.Open`), monta as zonas e responde em `dns.listen` por UDP e TCP, com `server.NewResponder` e `server.Listen`. Os
   avisos do banco vão para o log. Banco que não abre impede o início, com o motivo.
2. Ordem de partida e de parada: só fica pronto (`/readyz`) com as zonas carregadas e as portas abertas; ao encerrar, para de aceitar, termina o
   que está em curso e fecha o banco por último, em até 10 segundos.
3. Escrita parada por erro de disco (`WritesStopped`) aparece em `/readyz`, nas métricas e no log, sem parar as consultas.
4. Contagens da escuta (`Listener.Stats`) em `/metrics`, conforme a specs/014. Redes isentas do limite de respostas vêm da configuração.
5. `config check` (texto e `--json`) e o registro `started` dizem qual conjunto de padrões vale, o do host ou o da imagem (revisão da 104).
6. `make dev-up` sobe três servidores que respondem REFUSED para zona não hospedada.

## Critérios de aceite

- [ ] Uma zona gravada no banco é respondida por UDP e TCP, em IPv4 e IPv6, pelo binário e pela imagem, com raiz somente leitura.
- [ ] Uma edição gravada aparece na resposta seguinte, sem reinício.
- [ ] SIGTERM com consultas em curso: nenhuma resposta cortada, e saída em até 10 s.
- [ ] Porta ocupada, banco danificado e chave mestra errada: mensagem que diz o motivo, e código de saída de erro.
- [ ] Definition of Done (specs/002) atendida
