# D-0045 — Tipos de registro editáveis no MVP

Status: provisória (revisar se um domínio real precisar de outro tipo)
Data: 2026-12-11

## Contexto

O protocolo próprio precisa de uma lista fechada de tipos para implementar e testar.

## Decisão

SOA, NS, A, AAAA, CNAME, MX, TXT, PTR, SRV, CAA, DS, TLSA, SSHFP, SVCB e HTTPS.

## Motivo

Cobre sites, e-mail, DNS reverso, delegação com DNSSEC e certificados.

## Alternativas rejeitadas

Nenhuma alternativa foi avaliada na entrevista.

## Consequências

- DNSKEY, RRSIG, NSEC, NSEC3 e NSEC3PARAM são gerados pelo servidor, não editados.
