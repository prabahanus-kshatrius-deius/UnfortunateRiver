# UnfortunateRiver

UnfortunateRiver is a peer-to-peer betting program written in Go that lets people bet Monero (XMR) on future events without a website, company, or middleman holding anyone's money.

## How it works

1. **Identity and local storage**: The first time you run the program, it creates an Ed25519 keypair, asks for your Monero payout address, and saves everything—along with your I2P keys, open markets, and escrow vaults—into an encrypted `identity.enc` file inside your data directory (default `./pm_data`). You can also export or import an encrypted recovery bundle from the menu.
2. **Peer-to-peer network over I2P**: Instead of connecting to a central server, every node connects to other users over the I2P network through the local SAMv3 bridge. Nodes maintain a distributed hash table (Kademlia DHT) to store and look up signed market listings, oracle announcements, oracle votes, and disputes.
3. **Creating a bet**: A market creator writes a question, chooses one of three bet formats—**binary** (YES/NO), **categorical** (a list of custom outcomes), or **scalar** (a numeric range between a minimum and maximum)—picks the outcome they are backing (for binary or categorical bets), sets the XMR liquidity, and sets a closing Monero block height. The listing is signed and published to the network, and a panel of up to 3 active oracles is deterministically assigned to it.
4. **Accepting a bet and locking funds (2-of-3 multisig)**: When another user accepts a market, the creator, the bettor, and an assigned oracle run Monero's 2-of-3 multisig setup to generate a single shared Monero vault address. Both players send their XMR wagers to that address. A background watchtower checks on-chain transaction confirmations so neither side can fake a deposit, and because spending requires 2 out of 3 signatures, no single person can steal the pot.
5. **Voting and dispute window**: After the closing block height passes, the assigned oracles vote on what happened. Once at least 2 oracles agree on the same result, a 144-block waiting window (around 4.8 hours) opens. During that window, anyone can publish a signed dispute with evidence, which blocks automatic payout until resolved.
6. **Payouts, draws, and refunds**:
   - **Normal win**: Two of the three keyholders sign the payout transaction. The winner receives the pot minus the Monero transaction fee and a 1% fee paid to the oracle.
   - **Scalar outcome**: The pot (minus transaction and 1% oracle fees) is split proportionally between the bettor and creator depending on where the final number falls between the minimum and maximum bounds.
   - **Draws and cancellations**: In binary or categorical bets, if the creator and bettor both picked the same outcome—or if the oracles declare the event a draw, canceled, or invalid—both players get their own XMR back, splitting the transaction fee evenly with no oracle fee.
   - **Incomplete funding**: If 24 hours pass and only one player deposited into the vault, the funded player can request a refund transaction back to their own address.

## Requirements

- Go 1.22 or newer
- An I2P router with the SAMv3 bridge enabled (default: `127.0.0.1:7656`) — if unavailable, the program starts in offline mode
- `monero-wallet-rpc` and `monerod` for multisig vaults, deposit checks, and block height queries (Monero stagenet is recommended for testing)

## Running

Run the built-in self-tests to verify XMR parsing, payout math, draw refunds, replay protection, and signature checks without needing I2P or Monero running:

```bash
go mod tidy
go run . -self-test
```

Start the interactive CLI:

```bash
go run .
```

Start the CLI with the local read-only HTTP JSON API (`/health`, `/markets`, `/oracles`, `/vaults`):

```bash
go run . -api-addr 127.0.0.1:8080
```

## Configuration

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `I2P_SAM_ADDR` | `127.0.0.1:7656` | Local I2P SAMv3 bridge address |
| `I2P_BOOTSTRAP_PEERS` | *(empty)* | Comma-separated `.b32.i2p` addresses of initial peers |
| `XMR_WALLET_RPC` | `http://127.0.0.1:18082/json_rpc` | `monero-wallet-rpc` endpoint |
| `XMR_DAEMON_RPC` | `http://127.0.0.1:18081/json_rpc` | `monerod` JSON-RPC endpoint |
| `XMR_RPC_USER` | *(empty)* | Digest auth username for `monero-wallet-rpc` |
| `XMR_RPC_PASS` | *(empty)* | Digest auth password for `monero-wallet-rpc` |
| `XMR_WALLET_PASS` | *(empty)* | Password used when opening or creating per-vault wallets |

## Status

This is experimental software. Test on Monero stagenet before using real XMR.

## License

MIT
