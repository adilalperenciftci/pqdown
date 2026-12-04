# Questions

## Does a `pass` grade prove that a deployment cannot be downgraded?

No. It means the selected probes produced no failure or warning under the tested endpoint, trust root and policy. Other endpoints, load balancers, clients and configurations can differ.

## Why can a server that supports PQ receive `mixed`?

It may select a classical share when both kinds were offered, permit a classical fallback, or resume a PQ session without fresh PQ key exchange. TLS can permit these choices. Apply `--require-pq` when the deployment requires PQ on every completed connection.

## Why does B4 say `not-applicable`?

B4 needs a session ticket from a verified PQ handshake. If none arrives before the bounded wait, it cannot test either PSK mode.

## What does B1 establish?

The relay removes PQ groups and shares from the outgoing ClientHello. A classical server response alone is insufficient. The test also checks that the original client rejects the altered transcript during TLS authentication.

## Does the tool decrypt application traffic?

No. It completes handshakes and records handshake messages. It does not send application requests or recover keys from unrelated connections.

## Can I scan an address range?

The command accepts one `host:port` target. It has no target-list or range mode. Test systems you own or are authorized to assess.
