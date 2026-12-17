// Package sync implements the multi-master synchronization engine between udns-server nodes
// (specs/008, D-0011, D-0012).
//
// Each server connects to every other server in the group over TCP with TLS 1.3 using an
// ephemeral self-signed certificate. Trust comes exclusively from the shared group secret:
// immediately after the TLS handshake, both peers prove knowledge of the secret with an
// HMAC-SHA-256 bound to the TLS 1.3 exported keying material and their connection role
// ("client" or "server"). No data is accepted before mutual authentication succeeds.
//
// All database reads and writes go through internal/store. Local writes never wait on any
// peer, and each peer connection has a bounded outbound queue that drops slow or stalled
// peers without affecting local operations or other connections.
package sync
