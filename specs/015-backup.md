# 015 — Backup e restauração

Status: aprovada
Depende de: 007, 008

## Contexto

As cópias entre servidores protegem contra a perda de uma máquina, mas não contra uma exclusão errada que se propaga,
nem contra a perda de todas.

## Requisitos

- RF-01: gerar um backup cifrado por dia, sem parar o servidor.
- RF-02: guardar cópias locais e enviar a um armazenamento compatível com S3.
- RF-03: restaurar tudo só com o arquivo e a chave do backup.
- RF-04: gerar, listar, conferir e restaurar pela CLI.

## Comportamento

### Conteúdo e cifra

- Cópia consistente do banco, sem sessões nem registros de acesso.
- Os segredos do banco são decifrados com a chave mestra e protegidos só pela cifra do backup, para que a restauração
  não dependa da chave mestra antiga.
- Comprimido e cifrado com AES-256-GCM, com a chave de 32 bytes definida em `backup.key`.
- Sem `backup.key`, o backup automático não roda, e a tela e os logs avisam.
- A chave do grupo e a configuração local **não** entram; a documentação orienta a guardá-las à parte.
- Os limites de segurança de 128 MiB para a carga descomprimida e 128 MiB para o arquivo cifrado são aplicados de forma simétrica tanto na criação quanto na verificação e na restauração; qualquer backup que exceda esses limites falha antes de gravar, enviar ao S3 ou rotacionar cópias anteriores, sinalizando falha em logs, métricas e `/status`.
- A criação, a verificação e a restauração processam os blocos do snapshot em streaming (usando staging efêmero em `tmp/` cifrado com chave AES-256-GCM mantida apenas em memória, removido imediatamente ao concluir ou na partida seguinte após queda), interrompendo a exportação assim que a carga descomprimida excede 128 MiB sem acumular o snapshot inteiro em RAM.

### Agenda e destinos

- Diário, às 03:00 UTC por padrão, com atraso aleatório de até 30 minutos.
- Local: pasta `backups/`, com as 7 últimas cópias.
- S3: caminho `<prefixo>/<nome do servidor>/`, com 30 dias. Falha no envio é repetida até o próximo backup e
  sinalizada.

### Restauração

| Situação | Como |
|---|---|
| Erro em registros ou zona | restaurar pelo histórico ([007](007-armazenamento.md)); o backup não é necessário |
| Um servidor perdido | instalar de novo e entrar no grupo; a cópia vem dos outros |
| Zona fora do histórico | `backup restore --zone`: extrai a zona do backup e a grava como edição nova |
| Todos os servidores perdidos | `backup restore --new-group`: cria um grupo novo a partir do backup; os demais entram nele vazios |

- O servidor restaurado recebe identidade nova, para não repetir sequências já usadas.
- Restaurar sobre um servidor com dados exige confirmação explícita.
- Um backup de versão anterior é aceito e migrado; de versão mais nova, recusado.

## Interfaces e contratos

`udns-server backup create | list | verify | restore`. Credenciais do S3 na configuração local.

## Dados

Retenção em [004](004-dados-e-retencao.md).

## Critérios de aceite

- [ ] Um grupo novo, criado só com o arquivo e a chave, responde igual ao original, com o mesmo DS em cada zona.
- [ ] Um arquivo alterado ou com chave errada é recusado antes de qualquer gravação.
- [ ] Gerar o backup na escala de referência não tira o servidor das metas de desempenho.
- [ ] O envio é testado contra um armazenamento compatível com S3 em contêiner.

## Fora de escopo

- Backup incremental e outros destinos remotos.

## Decisões relacionadas

D-0019, D-0035, D-0037
