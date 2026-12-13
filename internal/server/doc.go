// Package server answers DNS queries (specs/005). A Responder turns a message into its answer: it
// knows nothing of sockets, reads the zones through the Source interface, and never touches the
// database.
package server
