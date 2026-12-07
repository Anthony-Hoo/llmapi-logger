// Package interceptor provides the inbound interceptor interface, registry
// and execution chain that runs after a route match and before a request is
// forwarded to NewAPI; the first rejection short-circuits the chain.
package interceptor
