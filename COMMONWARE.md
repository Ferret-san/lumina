# Lumina on Commonware-finalized chains

> **Experimental and unaudited.** Research code for local devnets; not for networks that secure
> real value.

This branch lets Lumina (native and in the browser) follow and sample celestia-app chains that
are finalized by Commonware simplex consensus through
[commonware-abci](https://github.com/celestiaorg/commonware-abci) instead of CometBFT.

Such chains serve Tendermint-shaped headers whose commits carry Commonware finalization
signatures, plus a per-height proof (`ExtendedHeader.commonware_proof`, protobuf field 5).
`celestia_types::commonware` verifies them. It is a port of the `header/commonware` package of the
[celestia-node `commonware` branch](https://github.com/Ferret-san/celestia-node/tree/commonware),
and both accept and reject the same headers:

- `ExtendedHeader::validate` checks the proof instead of `header.hash() == commit.block_id.hash`
  and `verify_commit_light`. It checks the certified block's digest, height, view, parent, time,
  data root, app hash (when certified) and proposer, and that the ed25519 finalize signatures hold
  more than 2/3 of the epoch's voting power.
- `ExtendedHeader::verify` follows validator-set changes only through epoch transition
  certificates (more than 2/3 of the previous epoch). It never trusts `NextValidatorsHash`, and
  skips headers with Tendermint's 1/3 trusting rule.
- Headers without a proof are verified exactly as before.

Proof version 1 is a block with its own finalization certificate. Version 3 is a block that
simplex finalized through a descendant's certificate: it carries that certificate plus the light
headers from the certified block down to the target, linked by parent digests. Multimmit proofs
(`abci-multimmit`, version 2) are rejected for now.

## Changes

- `proto/vendor/header/pb/extended_header.proto`: `bytes commonware_proof = 5`.
- `types/src/commonware.rs`: proof parsing and verification, with tests against 81 headers
  recorded from a devnet (2+ epoch transitions) and tampering cases.
- `types/src/extended_header.rs`: the `commonware_proof` field (protobuf and JSON), plus dispatch
  in `validate` / `verify`.
- `node-wasm`: `NodeConfig.customNetworkId`, so the browser node can join a custom network (the
  devnet's chain id) with `Network.Private`.
- `node/src/p2p/shrex/client.rs`: in wasm, 5 s (instead of 1 s) to open a stream and send a
  request. Over WebTransport, opening a stream often takes longer than a second; giving up early
  made browser nodes retry the same peer and sample slowly.

For a ready-made page that runs this node and draws every sampled share, see the
[explorer](https://github.com/celestiaorg/commonware-abci/tree/main/explorer) in commonware-abci.

## Run against a commonware-abci devnet

In commonware-abci (see its `docs/celestia-node.md`):

```sh
APP=celestia scripts/devnet.sh start
CELESTIA=../celestia-node/build/celestia scripts/celestia-node.sh start   # bridge on 127.0.0.1:2121
curl -s -X POST -H 'Content-Type: application/json' http://127.0.0.1:26800 \
  -d '{"jsonrpc":"2.0","id":1,"method":"p2p.Info","params":[]}'          # bridge addresses
```

Natively:

```sh
cargo build --release -p lumina-cli
target/release/lumina node --network simplex-devnet-1 --in-memory-store \
  --bootnode /ip4/127.0.0.1/tcp/2121/p2p/<bridge peer id>
```

In the browser (WebTransport):

```sh
wasm-pack build node-wasm
(cd node-wasm/js && npm i) && (cd cli/js && npm i && npm run build)
cargo build --release -p lumina-cli --features browser-node
target/release/lumina browser --listen 127.0.0.1:9876
```

Then select **Private** in the page's network list and, in the console, before pressing Start:

```js
window.config.customNetworkId = "simplex-devnet-1"
window.config.bootnodes = ["/ip4/127.0.0.1/udp/2121/quic-v1/webtransport/certhash/.../certhash/.../p2p/<id>"]
window.config.usePersistentMemory = false
```

Tested: `cargo test -p celestia-types` (all tests, including version-3 chain proofs and
tampering cases). The native node sampled 295 blocks of a live devnet, and the wasm node in
Chrome connected over WebTransport and sampled 613 blocks, with no errors. On a four-region Vultr
devnet the browser node sampled thousands of blocks at 1 s block time with no failed samples.
