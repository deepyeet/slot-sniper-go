// Package e2e is the T5.4 multi-node end-to-end suite (PLAN.md
// Rev 7): the 11 mandatory production-path scenarios over real
// SQLite WAL + coord + rpc + rpcclient + execjournal + engine +
// execnode, with faketsnet (and, for scenario 1, the guarded
// loopback transport) between executors and coordinator and the
// loopback fakesite as the provider site. No browser, no live
// tailnet, no live provider: the weversejp provider is built via
// its loopback-only NewFakeSite constructor (the production
// Assemble path deliberately wires a provenance-blocked provider,
// so the node is assembled here from the same production seams
// Assemble uses — rpcclient state, engine, distinct deterministic/
// agent gates, journal, session store — with only the provider
// endpoint and the takeover browser hooks substituted).
//
// This package has no production code; doc.go exists so the
// archtest import allowlist can name it (test-only, no imports).
package e2e
