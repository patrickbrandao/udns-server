# 007 — Armazenamento

Status: aprovada
Depende de: 001, 005

## Contexto

O banco guarda tudo o que precisa sobreviver a um reinício. A memória guarda as zonas prontas para resposta.

## Requisitos

- RF-01: gravar cada lote por inteiro ou não gravar nada.
- RF-02: dar a cada item uma versão comparável entre servidores.
- RF-03: recusar edição baseada em versão antiga.
- RF-04: guardar histórico e restaurar valores.
- RF-05: cifrar segredos em disco.
- RNF-01: com 50 mil registros assinados, o processo cabe nos 256 MB do contêiner e inicia em até 10 segundos na
  máquina de referência.

## Comportamento

### Versão

Uma versão tem três partes, comparadas nesta ordem:

1. hora, em milissegundos Unix UTC (48 bits);
2. contador (16 bits);
3. identidade do servidor que a criou (64 bits, sorteada no primeiro início).

Regras:

- Ao criar: a hora é a maior entre o relógio local e a da última versão vista. Se for igual à última, soma 1 ao
  contador; se o contador estourar, soma 1 milissegundo à hora.
- Ao receber: a última versão vista passa a ser a maior entre a local e a recebida.
- A última versão vista é gravada no banco, para não regredir após reinício.
- Uma versão recebida mais de 10 segundos à frente do relógio local é aceita e gera sinal de relógio divergente.
- Uma versão recebida mais de 24 horas à frente não é aplicada por ora: gera aviso, e o lote é tentado de novo depois. Sem
  esse limite, uma única versão absurda prenderia o relógio de todo o grupo para sempre.

### Itens versionados

| Item | Identificado por |
|---|---|
| Zona | nome e view |
| Conjunto de registros | zona, view, nome e tipo (inclui metadados opcionais por conjunto: `disabled`, `comment`, `expires_at`, `auto_hints` e `weights`, `D-0008`) |
| Conta | nome de usuário |
| Permissão | conta e zona |
| Token de API, chave TSIG | identificador próprio |
| Chave DNSSEC, com a situação do DS dela | zona e identificador próprio |
| Estado do DNSSEC: o que foi pedido e NSEC ou NSEC3 | zona |
| Servidor do grupo | identidade do servidor |
| Grupo de registros e conjunto de registros de grupo (`KindRecordGroup`, `KindGroupRRset`, F18, [021](021-grupos-de-registros.md)) | nome do grupo; grupo, nome relativo e tipo (inclui `meta` e flag `merge`) |
| Permissão granular por zona/view (`KindScopedPermission`), por grupo (`KindGroupPermission`), Tenant (`KindTenant`) e membro de Tenant (`KindTenantMember`, F19, [022](022-multi-tenancy-e-views-granulares.md)) | conta e zona; conta e grupo; slug do tenant; conta e tenant |
| Regra `$GENERATE` dinâmica (`KindGenerateRule`, F21, [023](023-generate-dinamico-direto-e-reverso.md)) | zona, view e identificador próprio |
| Chave privada identificada e versões (`KindManagedKey`, `KindManagedKeyVersion` com parte sigilosa), certificado de zona/registro e versões (`KindZoneCertificate`, `KindZoneCertificateVersion`) e conta ACME compartilhada de certificados de zona (`KindZoneCertAccount` com parte sigilosa) (F23, [025](025-certificados-automaticos-e-chaves-pqc.md), `D-0074`) | zona e `key_id` / `key_id:version`; zona e `cert_id` / `cert_id:version`; nome do perfil ACME |

- No MVP, a view é sempre a padrão.
- Os metadados por conjunto de registros (`disabled`, `comment`, `expires_at`, `auto_hints` e `weights`, F10/F11) residem na própria unidade `KindRRset` (`rrset.meta`, `change.meta`/`previous_meta`, `reserve.meta` e `dropped_rrset.meta`, introduzidas na migração 0008), nunca no item único `KindZone` (`D-0008`). Editar registros ou seus metadados não altera a versão de `KindZone`, não consome item extra no limite de 1000 itens por lote, não sujeita a zona ao teto agregado de 511 KB em `KindZone`, restaura e limpa metadados atomicamente em `Store.Restore` e `DNS UPDATE`, e mantém atualização incremental (`patchZone`) e histórico `IXFR`. A migração 0008 transfere automaticamente `ZoneData.RRsetMeta` legado para `rrset.meta`, e a leitura mantém fallback retrocompatível para lotes/cópias de nós da versão minor anterior (`D-0034`).
- Excluir grava uma marca de exclusão com versão nova.
- Excluir uma zona ou conta torna sem efeito todos os itens dela. Recriá-la não traz de volta os antigos, nem os que
  outro servidor gravar depois sem saber da exclusão: cada alteração leva a versão de criação da zona ou conta que a
  origem conhecia.
- Uma zona ou conta segue a regra da maior versão: uma exclusão mais nova que a recriação vale, mesmo feita por quem
  ainda não sabia dela. Entre duas recriações simultâneas, vence a mais nova inteira. Nos dois casos, o histórico mostra o
  que perdeu e o resultado da gravação avisa, para que se possa restaurar.
- Duas criações simultâneas de um nome que nunca existiu juntam os itens das duas, pela mesma regra de cada item (D-0008).
- O nome de uma conta não muda depois de criado.

### Lote

- De 1 a 1000 itens e até 1 MB. Tem identidade do servidor de origem, número de sequência daquele servidor, autor,
  origem (web, API, MCP, DNS UPDATE, CLI), hora e itens com valor anterior e novo.
- Todos os itens de um lote recebem a mesma versão.
- Os segredos não ficam no histórico. Um lote antigo repassado sem o segredo diz isso, e o item fica marcado até chegar a
  versão mais nova, ou o mesmo lote vindo de quem o tem inteiro. Enquanto isso, ele não é usado para assinar nem
  autenticar, e só é editado informando o segredo.
- Um item ocupa no máximo 511 KB (contando o valor, os metadados opcionais `meta` de `KindRRset` e a parte sigilosa).
- Uma alteração que perdeu, mas que uma exclusão ainda não recebida tornaria vencedora, fica guardada em reserva. Sem ela,
  o resultado dependeria da ordem de chegada. São até 256 por item; servidores corretos precisam de no máximo uma por
  servidor. Passar do limite gera aviso e indica servidor com defeito: a mais antiga sai, e volta a partir dos lotes
  guardados quando houver lugar.
- A exclusão de uma zona leva a versão da alteração mais nova da zona que a origem conhecia. O histórico marca como perdido
  o conteúdo da zona (a zona, os conjuntos e as chaves DNSSEC) que for mais novo que ela. Para chaves TSIG e permissões, o
  lote não diz se a origem as conhecia, e elas não recebem essa marca.
- Antes de gravar, o lote é validado como um todo contra a zona resultante. Ele é recusado só pelos problemas que
  introduz; os que a zona já tinha, por edições simultâneas, viram aviso.
- O histórico é formado pelos lotes guardados.

### Edição concorrente

Cada alteração informa a versão lida de cada item. Se o item mudou, o lote inteiro é recusado, com o valor atual na
resposta. DNS UPDATE usa, no lugar disso, os pré-requisitos da RFC 2136.

### Restauração

Restaurar um valor cria um lote novo com o conteúdo antigo. É possível restaurar um conjunto, um lote ou a zona em
um instante do histórico.

### Serial do SOA

- **Zonas Primary e Catalog (F15, `D-0062`):** o serial é calculado como `max(unix_seconds, previous_serial + 1)` em aritmética mod 2³² (RFC 1982), nunca diminuindo e avançando estritamente em pelo menos `+1` a cada lote aplicado na zona — mesmo quando ocorrem múltiplas edições no mesmo segundo — para garantir consistência de **IXFR** e **DNS NOTIFY** ([019](019-transferencias-secundarias-e-catalogo.md)).
- **Zonas Secondary (F15):** o serial é o recebido do Primary externo na última transferência válida.

### Dados locais de zonas Secondary e histórico IXFR (F15, `D-0062`)

- A configuração da zona `secondary` ou `secondary_catalog` é um item versionado sincronizado via P2P; os **RRsets transferidos** e o **estado operacional** (`serial`, `last_refresh`, `expire_at`, `last_error`, validação ZONEMD) residem em tabelas locais do SQLite (`local_secondary_*`), fora da replicação HLC, para que cada nó puxe independentemente do Primary externo ([019](019-transferencias-secundarias-e-catalogo.md)).
- A tabela `local_secondary_rrset` usa chave primária `(zone, owner, rrtype, covered_type)` (migração `0009`), onde `covered_type` identifica o `type covered` (RFC 4034 §3.1) para registros `RRSIG` (`0` nos demais tipos), preservando TTLs distintos por tipo coberto e evitando colapso ou estouro do teto de 32 KB em `owner` com múltiplos `RRSIG`s. A migração `0009` desmembra automaticamente linhas `RRSIG` legadas por `covered_type`.
- O histórico de diffs IXFR por serial SOA de zonas Primary/Catalog é mantido localmente a partir dos lotes aplicados, com retenção configurável em [004](004-dados-e-retencao.md). Quando um serial solicitado não estiver no histórico local, o servidor responde com fallback automático para AXFR.

### Zonas em memória

- Consultas leem uma cópia imutável; a edição monta outra e troca de uma vez.
- A troca só ocorre depois de o banco confirmar a gravação e de as assinaturas estarem prontas.

### Segredos

- Chaves DNSSEC, chaves TSIG, chaves privadas identificadas (`KindManagedKeyVersion`) e contas ACME compartilhadas (`KindZoneCertAccount`) são cifradas com AES-256-GCM e a chave mestra.
- Só conta, token, chave TSIG, chave DNSSEC, versão de chave privada identificada (`KindManagedKeyVersion`) e conta ACME compartilhada (`KindZoneCertAccount`, protocolo P2P `v5`) têm parte sigilosa. Um lote que a traga, ou diga que ela falta, em outro tipo de item é recusado.
- Itens de certificados de zona/registro e chaves privadas identificadas (inclusive histórico de 5–30 anos) residem apenas no SQLite e são lidos sob demanda pela API/MCP/cert-manager, nunca ocupando memória do snapshot imutável de respostas DNS (`025`).
- Sem a chave mestra correta, o processo não inicia e explica o motivo.
- O banco guarda um verificador da chave, que distingue chave errada de banco danificado. Uma chave ausente só é
  criada quando ainda não há banco.
- **Zeragem explícita em memória (F17, `D-0064`):** buffers `[]byte` temporários usados para `master.key`, `backup.key`, segredos TSIG e chaves privadas DNSSEC são limpos com `clear()` imediatamente após cifragem/decifragem ou uso criptográfico.

### Pasta de dados

- Um só processo por pasta de dados: a trava é da própria pasta (`flock`) e some com o processo. O segundo é recusado.
- Uma transação só é confirmada depois de gravada em disco (`fsync`).
- Se `udns.db-wal` existe, o cabeçalho, o esquema e a chave são conferidos depois da recuperação do log, só com leitura.
  Uma recusa nessa fase não altera nenhum dos dois arquivos.
- Se essa gravação falhar, o resultado é desconhecido: o erro diz isso, e o banco recusa novas gravações até o processo
  reiniciar. As consultas continuam a ser respondidas. Depois do reinício, o lote está inteiro ou ausente.
- `udns.db` e `master.key` não podem ser links simbólicos.

### Migrações

- Numeradas e aplicadas no início, cada uma em uma transação.
- Antes de aplicar, o servidor copia o banco para `udns.db.schema-<n>`, com `<n>` da versão de origem. As duas cópias
  mais novas ficam.
- Banco de versão mais nova que o programa impede o início (`ErrNewerSchema`).
- **Volta de versão (`D-0066`):** em grupo multi-nó com pares saudáveis, o rollback de um servidor deve ser feito por
  **reingresso limpo** (remover `udns.db*` ou usar pasta limpa, remover a identidade antiga nos pares e iniciar o binário
  anterior para receber a cópia completa via `D-0034`, sem perda de edições nem reutilização de sequência); restaurar
  `udns.db.schema-<n>` (removendo `udns.db-wal` e `udns.db-shm`) só se aplica a **servidor isolado (nó único)** ou a
  **rollback simultâneo de todo o grupo**, pois a cópia preserva `ServerID` e `origin.highest` pré-migração.

## Interfaces e contratos

`internal/store` oferece aos demais pacotes: ler zona, gravar lote, aplicar lote recebido, listar histórico e
assinar mudanças. Arquivo do banco: `udns.db`, na pasta de dados.

## Dados

Todos os itens acima, mais registros de acesso e auditoria, que não são versionados. Prazos em
[004](004-dados-e-retencao.md).

## Critérios de aceite

- [ ] Interromper o processo em qualquer ponto da gravação deixa o lote inteiro ou nada.
- [ ] Aplicar os mesmos lotes em qualquer ordem dá o mesmo estado final, em teste com ordens aleatórias.
- [ ] Um servidor com relógio 1 hora adiantado não faz nenhuma edição posterior ser ignorada.
- [ ] Uma cópia do banco, sem a chave mestra, não revela nenhum segredo.

## Fora de escopo

- PostgreSQL e outros bancos.

## Decisões relacionadas

D-0008, D-0009, D-0017, D-0019, D-0025, D-0035, D-0043, D-0062, D-0063, D-0064, D-0066, D-0068, D-0069, D-0070, D-0071, D-0072, D-0074
