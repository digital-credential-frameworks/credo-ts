---
'@credo-ts/didcomm': patch
---

Discover Features now lists Trust Ping, which the agent already answers: `https://didcomm.org/trust_ping/1.0` always, and `https://didcomm.org/trust-ping/2.0` when DIDComm v2 is enabled. Before this, a peer that queried for trust ping got an empty disclosure list.
