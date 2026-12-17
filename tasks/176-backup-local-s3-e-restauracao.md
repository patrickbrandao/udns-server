---
id: "176"
status: em-andamento
responsavel: agy/dados-176
reservada-em: 2026-12-17
papel: dados
fase: F4
spec: specs/015-backup.md
depende-de: ["173"]
arquivos:
  - internal/backup/
  - docs/backup.md
  - docs/README.md
  - CHANGELOG.md
---

# Backup local cifrado (AES-256-GCM), envio para S3 (SigV4), agenda diária e restauração

## O que fazer

Implementar o pacote `internal/backup/` cumprindo integralmente `specs/015-backup.md`, `specs/004-dados-e-retencao.md`, `D-0035`, `D-0037` e `D-0053`:

1. **Formato do arquivo de backup e criptografia (`specs/015:20-27`, `D-0053`):**
   - Cópia consistente do banco (`store.ExportSnapshot`), **sem sessões nem registros de acesso** (`specs/015:22`).
   - Os segredos do banco (chaves DNSSEC privadas, segredos TSIG, hashes/e-mails em `Private`) são decifrados da `master.key` durante a exportação e protegidos exclusivamente pela cifra do backup (**AES-256-GCM** com `backup.key` de 32 bytes e nonce aleatório de 12 bytes, sobre payload gzip), usando o cabeçalho fixo (magic + versão de formato + versão de schema SQLite + timestamp + server name) como AAD.
   - A chave do grupo e a configuração local **não** entram no backup.
   - `Verify(path, key)` valida cabeçalho, compatibilidade de versão (recusa versão de formato/schema mais nova; aceita anterior), decifra/autentica o GCM, descomprime e valida integridade do snapshot **sem gravar nada no disco**. Arquivo adulterado (1 bit trocado) ou chave errada é recusado imediatamente (`specs/015:60`).
2. **Backup local e rotação (`specs/015:31-32`):**
   - Salva atomicamente (temp + fsync + rename, permissão `0600`, sem seguir symlinks) em `<data_dir>/backups/` com nome ordenável contendo timestamp UTC e nome do servidor.
   - Mantém as `backup.local.keep` últimas cópias (padrão 7), removendo excedentes mais antigos.
   - `ListLocal` lista cópias locais com nome, timestamp, tamanho e destino.
3. **Cliente S3 compatível com AWS Signature Version 4 (`internal/backup/s3.go`, `specs/015:33-34`):**
   - Implementado sobre `net/http` + `crypto/hmac` + `crypto/sha256` (zero SDK externo, `D-0024`).
   - Suporta `endpoint`, `bucket`, `prefix`, `region`, `access_key`, `secret_key` (path-style compatível com MinIO/RustFS/Garage/AWS S3).
   - Caminho `<prefix>/<server_name>/<filename>`; operações `PutObject`, `ListObjectsV2`, `GetObject` e `DeleteObject`; limpeza automática de backups no S3 mais antigos que `backup.s3.max_age` (padrão 30d).
   - Retry exponencial em falha de envio até o próximo backup agendado, expondo estado/erros para logs, `/status` e métricas (`udns_backup_*`).
4. **Agendador diário (`specs/015:26,31`):**
   - Sem `backup.key`, o backup automático não roda e avisa via log/status.
   - Com `backup.key`, agenda diária no horário UTC configurado (`backup.schedule`, padrão `03:00`) + atraso aleatório de até 30 minutos; não para o servidor nem bloqueia consultas DNS.
5. **Restauração (`specs/015:36-47`):**
   - `RestoreNewGroup(backupPath, key, targetDataDir, force)`: valida o arquivo antes de qualquer gravação; recusa se `targetDataDir` já tem dados sem `force`; cria banco limpo com nova `master.key`, **nova identidade de servidor (`ServerID`)** e novo `group_id`, importa todos os dados/chaves DNSSEC/TSIG/contas/permissões/tokens e garante que as zonas assinadas mantêm exatamente os mesmos registros DS!
   - `RestoreZone(backupPath, key, liveStore, zoneName, author)`: valida o arquivo, extrai a zona solicitada (incluindo seus RRsets e estado) e grava como edição nova no `store` ativo (propagando pelo grupo como qualquer edição!).
   - Compatibilidade de versão: backup de schema anterior é aceito/migrado; de versão mais nova é recusado claramente.
6. **Testes e documentação (`internal/backup/*_test.go`, `docs/backup.md`):**
   - Testes cobrindo criação, verificação, adulteração de 1 byte (cabeçalho e ciphertext), chave errada, versão futura recusada, versão anterior aceita, rotação local (`keep`), S3 mock (SigV4 validado + `Put`/`List`/`Get`/`Delete` + retenção `max_age` + retry), agenda com relógio simulado, `RestoreNewGroup` (confirmando mesmo DS, novo `ServerID`, sem sessões/acessos, recusa sobre dados sem `force`), `RestoreZone` e `-race`.
   - Criar `docs/backup.md` (em inglês, orientando a guardar `backup.key`, segredo do grupo e configuração local à parte) e atualizar `docs/README.md` e `CHANGELOG.md`.

## Critérios de aceite

- [ ] Backup cifrado AES-256-GCM + restauração `--new-group` e `--zone` funcionam apenas com arquivo + chave, preservando o mesmo DS e atribuindo novo `ServerID`.
- [ ] Arquivo alterado ou chave errada é recusado antes de qualquer gravação.
- [ ] Cliente S3 SigV4, rotação local e rotação S3 testados com avanço de relógio.
- [ ] Cobertura Linux `internal/backup >= 85%`; `make check` passa por inteiro e a tarefa é removida no commit da entrega.
- [ ] Definition of Done (specs/002) atendida.
