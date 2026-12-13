// Package server answers DNS queries (specs/005). A Responder turns a message into its answer: it
// knows nothing of sockets, reads the zones through the Source interface, and never touches the
// database. A Listener has the sockets, over UDP and TCP, and what protects the server and others
// from who abuses them: it knows nothing of zones, and calls a Handler, such as Responder.Respond.
package server
