# 000 — Visão geral

Status: aprovada
Depende de: nenhuma

## Contexto

O udns-server é um servidor DNS **somente autoritativo**, de código aberto, em um único binário. Ele atende
domínios públicos e DNS reverso em vários servidores independentes: cada um guarda uma cópia completa, aceita
edições e continua funcionando se os outros caírem.

O problema que resolve: em um DNS com um só primário, a queda dele impede edições, e trocar o primário exige
intervenção. Aqui não há primário.

### Quem usa

| Pessoa | O que faz |
|---|---|
| Operador | instala, configura e atualiza os servidores |
| Administrador | cria contas e zonas, cuida do DNSSEC e acompanha a sincronização |
| Editor | altera os registros das zonas que lhe foram atribuídas |
| Leitor | consulta essas zonas e o histórico delas |
| Cliente automatizado | programa ou agente de IA que usa a API, o MCP ou o DNS UPDATE |

## Requisitos

Funcionais:

- RF-01: responder com autoridade às zonas cadastradas, diretas e reversas, por UDP e TCP.
- RF-02: assinar zonas com DNSSEC.
- RF-03: sincronizar zonas, contas, permissões e chaves entre todos os servidores do grupo.
- RF-04: aceitar edições em qualquer servidor, inclusive isolado.
- RF-05: administrar por interface web, API HTTP, CLI e MCP.
- RF-06: restringir cada conta às zonas atribuídas a ela.
- RF-07: atender à validação ACME DNS-01 por API e por DNS UPDATE com TSIG.
- RF-08: registrar o histórico das zonas e restaurar valores antigos.
- RF-09: gerar e restaurar backups cifrados, locais e em S3.
- RF-10 (depois do MVP): responder conforme o IP ou o país de origem (views).
- RF-11 (depois do MVP): atender DNS sobre TLS e DNS sobre HTTPS.

Não funcionais:

- RNF-01: projetado e testado com 5 servidores, 500 zonas e 50 mil registros.
- RNF-02: 10 mil consultas/s por servidor com 1 vCPU e 1 GB de RAM.
- RNF-03: 99% das respostas em até 5 ms de processamento, sem contar a rede.
- RNF-04: 99% das alterações visíveis em todos os servidores conectados em até 1 segundo, com rede normal.
- RNF-05: perder qualquer servidor não perde dados já sincronizados nem interrompe os demais.
- RNF-06: interface e documentação de uso em inglês.

"Rede normal" significa latência de até 100 ms entre servidores e perda de pacotes abaixo de 1%.

## Comportamento

Fluxos principais:

1. **Instalar o primeiro servidor:** o operador o marca como início do grupo e define a credencial inicial. O
   administrador entra, troca a senha e cria a primeira zona.
2. **Acrescentar um servidor:** o operador informa o segredo do grupo e os endereços dos demais. O servidor copia
   tudo e só então começa a responder.
3. **Publicar um domínio:** o administrador cria a zona, ativa o DNSSEC e cadastra NS e DS no registrador.
4. **Editar um registro:** o editor altera em qualquer servidor, e os demais respondem o valor novo.
5. **Emitir um certificado:** o cliente ACME grava o TXT por API ou DNS UPDATE, valida e o remove.
6. **Corrigir um erro:** o editor restaura o valor anterior pelo histórico.

## Interfaces e contratos

Ver [001](001-arquitetura.md) para os componentes e [INDEX](INDEX.md) para a spec de cada um.

## Dados

Dono e retenção de cada dado em [004](004-dados-e-retencao.md).

## Critérios de aceite

- [ ] Todos os testes automatizados de protocolo, carga e sincronização passam (critério de sucesso do MVP).
- [ ] RNF-01 a RNF-05 são medidos por testes repetíveis, com resultado registrado a cada versão.
- [ ] Todos os fluxos 1 a 6 têm um teste de ponta a ponta.

## Fora de escopo

- Recursão e cache.
- Transferência de saída (AXFR, IXFR) e NOTIFY para servidores de outro software.
- DNS sobre QUIC.
- Importação de zonas existentes no MVP (introduzida na F10, conforme D-0055).
- Sem versão prevista: autocadastro, cobrança e troca de resposta por monitoramento.

## Decisões relacionadas

D-0002, D-0003, D-0004, D-0005, D-0006, D-0007, D-0046, D-0054, D-0055, D-0056, D-0057
