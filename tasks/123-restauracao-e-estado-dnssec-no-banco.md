---
id: "123"
status: aberta
responsavel:
reservada-em:
papel: dados
fase: F2
spec: specs/007-armazenamento.md
depende-de: []
arquivos: [internal/store/, docs/storage.md, CHANGELOG.md]
---

# Restauração e estado do DNSSEC no banco

## O que fazer

1. Restaurar um conjunto, um lote ou a zona em um instante: cria um lote novo com o conteúdo antigo, pelas regras normais de validação e de versão.
   Restaurar um lote volta aos valores anteriores a ele, e diz o que mudou depois dele.
2. Simulação: o mesmo caminho, sem gravar, devolve o que mudaria e os problemas. Gravar exige a versão da zona vista na simulação.
3. Conteúdo perdido por conflito ou exclusão pode ser restaurado; segredos não voltam, e o resultado diz isso.
4. Estado do DNSSEC da zona e da chave (specs/006): estados, datas, TTL do DS, NSEC ou NSEC3. Cada passagem de estado é uma edição com versão, e
   duas simultâneas em servidores diferentes terminam em um estado válido.
5. As zonas em memória aceitam uma etapa antes da troca, para as assinaturas ficarem prontas: a consulta nunca vê zona meio assinada.

## Critérios de aceite

- [ ] Restaurar e depois desfazer a restauração devolve a zona ao estado anterior, em teste com histórias geradas.
- [ ] `make crash` inclui restaurações.
- [ ] Todas as ordens de chegada de duas passagens de estado simultâneas dão o mesmo resultado.
- [ ] A chave privada só sai do banco pela função própria, e nunca em log, erro, histórico nem simulação.
- [ ] Definition of Done (specs/002) atendida
