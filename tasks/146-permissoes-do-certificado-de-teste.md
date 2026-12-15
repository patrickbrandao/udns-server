---
id: "146"
status: em-andamento
responsavel: revisor
reservada-em: 2026-12-15
papel: revisor
fase: F2
spec: specs/003-infraestrutura-e-operacao.md
depende-de: []
arquivos: [test/containers/]
---

# Permissões do certificado temporário no teste da imagem

Achado baixo por inspeção na revisão da 129. Em Linux com `umask 077`, `writeCertificate` em
`test/containers/interface_test.go` pode criar a pasta com modo 0700 e os arquivos com 0600. O usuário
10001 da imagem não consegue lê-los no volume montado se o dono for outro usuário.

## O que fazer

Reproduzir em Linux com usuário do host diferente de 10001. Garantir que o contêiner possa ler o certificado
e a chave efêmeros no teste, preservando o isolamento da pasta de execução. Não mudar permissões da máquina
nem as regras para certificados do produto.

## Critérios de aceite

- [ ] Um teste cobre a criação com máscara restritiva e falha sem a correção.
- [ ] `make containers` passa com a máscara padrão e com `umask 077` em Linux.
- [ ] Definition of Done (specs/002) atendida
