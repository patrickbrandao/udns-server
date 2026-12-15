---
id: "147"
status: em-andamento
responsavel: dns
reservada-em: 2026-12-15
papel: dns
fase: F2
spec: specs/006-dnssec.md
depende-de: []
arquivos: [internal/dns/, internal/dnssec/]
---

# Consulta DS em delegação com CNAME devolve CNAME sem assinatura DNSSEC

Bug real de produto encontrado durante a verificação da tarefa 111 pelo novo teste com entradas distintas (`newinputs`) em `internal/dnssec` (`FuzzSign`).

## Causa raiz

Em `internal/dns/zone.go` (`Zone.Lookup`, linhas 399–422, no commit `1e57f34`):

1. Quando um nó de delegação (`Place == dns.Delegation`, `p.cut == p.node`) tem simultaneamente `NS` e `CNAME` (o que `dns.NewZone` permite com o aviso `ErrCNAMEAlone`, por exemplo após conflito de sincronização), e chega uma consulta de tipo `DS` para esse nome, a linha 399 corretamente não devolve `Referral` porque o `DS` pertence à zona pai (RFC 4035, §3.1.4.1).
2. Porém, na linha 411, `n.answer(TypeDS)` não encontra `DS` e cai no fallback de `CNAME`, devolvendo `Kind: Alias` com o `CNAME` da delegação.
3. Como `internal/dnssec/chain.go` assina apenas `DS` (e NSEC/NSEC3) em nós de delegação (`Place == dns.Delegation`), o `CNAME` sai sem assinatura `RRSIG`, produzindo resposta DNSSEC inválida (`bogus`: `CNAME has no signature`).

Reprodutor determinístico encontrado pelo `FuzzSign`: salvo em `/Users/patrickbrandao/.gemini/antigravity/brain/d097a059-5d3f-45ed-bc3f-c4c30fcdbc74/scratch/fuzzsign-repro` (nó de delegação com `NS` e `CNAME`, consulta `DS` com NSEC).

## O que fazer

1. Em `internal/dns/zone.go` (`Zone.Lookup`): quando o nó encontrado for a própria delegação (`p.cut == p.node`, com `t == TypeDS`), responder apenas com `DS` se existir, ou `NoData` (com SOA) caso contrário — nunca seguir `CNAME` nesse nó.
2. Conferir `internal/dns/patch.go`, `internal/dns/zonecheck.go` e `internal/dnssec/` para garantir coerência completa entre `Zone.Lookup`, `Zone.Patch` e a assinatura/prova NSEC e NSEC3 quando há delegação com `NS` + `CNAME` (com e sem `DS`, em consultas `DS`, `A`, `CNAME` e `ANY`).
3. Acrescentar testes unitários em `internal/dns` e `internal/dnssec` (incluindo entrada de regressão para `FuzzSign` em `internal/dnssec/testdata/fuzz/` ou teste dedicado com NSEC e NSEC3) que falhem sem a correção.

## Critérios de aceite

- [ ] Consulta `DS` para nó de delegação com `NS` + `CNAME` (sem `DS`) devolve `NoData` (não `Alias`/`CNAME`), e com `DS` devolve o `DS`, com provas NSEC e NSEC3 válidas.
- [ ] `FuzzSign` passa com o reprodutor da tarefa 111 e com novas entradas geradas (sem respostas `bogus`).
- [ ] `Zone.Patch` e `NewZone` produzem resultados e respostas idênticas nesses cenários.
- [ ] Definition of Done (specs/002) atendida
