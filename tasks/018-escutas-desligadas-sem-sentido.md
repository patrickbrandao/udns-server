---
id: "018"
status: em-andamento
responsavel: sub-agente api (sessão autônoma)
reservada-em: 2026-12-12
papel: api
fase: F0
spec: specs/016-configuracao-e-cli.md
depende-de: ["016"]
arquivos: [internal/config/, docs/configuration.md]
---

# Combinações sem sentido de escutas desligadas

Achados da revisão do commit `f4dda89` (tarefa 013), de severidade baixa. specs/016 RF-02 manda recusar "combinação
sem sentido".

## O que fazer

1. Com as cinco escutas desligadas (por variável ou por arquivo), `Load` devolve sucesso, sem aviso. Regra (D-0053):
   é erro quando `dns.listen`, `http.listen`, `https.listen` e `sync.listen` estão todas vazias, porque o servidor não
   teria o que servir. A mensagem cita as origens e, quando houver variável vazia, lembra o caso `${VAR:-}` do Compose.
2. Avisos novos, que não impedem o início: `sync.listen` vazia com `sync.peers` definidos (o servidor só inicia
   conexões e os outros não o alcançam); `https.listen` vazia com `cert_file` e `key_file` definidos (certificado sem
   uso); `dns.listen` vazia (o servidor não responde DNS).
3. `load.go`: a abertura do arquivo passa pela variável `openFile`, usada pelos testes, e por isso o gosec G304 não
   alcança a chamada. Registrar na linha, em comentário, que ler um caminho dado pelo operador é intencional e quais
   verificações o cercam (arquivo regular, tamanho máximo, `SameFile`).

## Critérios de aceite

- [ ] Cada regra tem teste por arquivo e por variável.
- [ ] Definition of Done (specs/002) atendida.
