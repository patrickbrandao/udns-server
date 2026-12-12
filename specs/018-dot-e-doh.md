# 018 — DNS sobre TLS e sobre HTTPS

Status: aprovada
Depende de: 003, 005

## Contexto

Consultas criptografadas, na fase F7, depois do MVP.

## Requisitos

- RF-01: DNS sobre TLS conforme a RFC 7858, na porta 853.
- RF-02: DNS sobre HTTPS conforme a RFC 8484, em `/dns-query`, com GET e POST.
- RF-03: usar o certificado do servidor, definido em [003](003-infraestrutura-e-operacao.md).

## Comportamento

- As respostas são iguais às de UDP e TCP, inclusive REFUSED para zonas não hospedadas.
- TLS 1.2 ou mais novo.
- DoT é sempre direto, sem proxy reverso. DoH segue os modos da parte HTTP, inclusive atrás do Traefik.
- Atrás de proxy confiável, as views usam o IP informado por ele.
- Os limites de conexão do TCP valem para DoT; o limite por origem vale para os dois.

## Interfaces e contratos

As chaves de configuração de DoT e DoH serão definidas no início da F7, como mudança de contrato aprovada pelo
usuário.

## Dados

O registro de consultas indica o transporte usado.

## Critérios de aceite

- [ ] Dois clientes independentes consultam por DoT e por DoH, com GET e POST.
- [ ] Trocar o certificado não derruba conexões em andamento.

## Fora de escopo

- DNS sobre QUIC e DoH com HTTP/3.

## Decisões relacionadas

D-0003, D-0004, D-0028, D-0029
