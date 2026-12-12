# D-0024 — Protocolo DNS escrito neste projeto

Status: aceita
Data: 2026-12-11

## Contexto

O usuário quer um projeto construído do zero, sem depender de softwares externos no que é essencial.

## Decisão

Mensagens, tipos de registro, DNSSEC e TSIG são escritos aqui, com a criptografia da biblioteca padrão de Go. Para o resto, bibliotecas externas são permitidas. Autorizadas: driver SQLite (D-0025), `golang.org/x/crypto`, leitor de YAML, leitor de MMDB e as da interface web (D-0026).

## Motivo

Controle total sobre a parte central do produto.

## Alternativas rejeitadas

Estas alternativas não devem ser propostas de novo, a menos que o usuário peça explicitamente.

- Biblioteca DNS pronta, como a miekg/dns: o usuário quer o protocolo próprio.
- Nenhuma biblioteca externa: obrigaria a reescrever banco e interface.

## Consequências

- É o maior custo e o maior risco do projeto; exige comparação com outros servidores e fuzzing (D-0032).
- Qualquer outra dependência exige decisão do usuário.
