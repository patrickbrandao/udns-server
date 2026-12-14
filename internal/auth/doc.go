// Package auth has the accounts, the passwords, the web sessions, the API tokens and the permissions
// (specs/010). It knows nothing of HTTP: the API, the MCP server, DNS UPDATE and the command line use it
// in the same way.
//
// A Caller is who asks for something: a web session, a token, a TSIG key or the operator of this
// server. Caller.Check is the only place that says what it may do, and looks at the accounts as they
// are at that moment. Accounts, permissions and tokens also change in other servers; what arrives from
// them counts from the first Check after it is in the database. Nothing has to be told to this package.
//
// Passwords and tokens go in and out as config.Secret, which never prints its value. No error of this
// package has a password, a token or anything made from one.
package auth
