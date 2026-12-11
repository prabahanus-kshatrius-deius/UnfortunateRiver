# UnfortunateRiver

**UnfortunateRiver** is a private, peer-to-peer prediction market written in Go. It lets people bet on real-world outcomes without a central company, website, or middleman holding everyone's money. Instead, all messages travel privately over the **I2P** anonymity network, and every bet's money is locked in its own isolated **Monero (XMR)** 2-of-3 multisig vault.

## How It Works 

Imagine two people want to bet on an outcome—say, *"Will it rain in Tokyo tomorrow?"*—without trusting each other or a website:

1. **A Shared Digital Safe (2-of-3 Multisig)**  
   Instead of sending money to one person or a big shared pot, each bet gets its own brand-new Monero vault with **3 keys**:
   - **Key 1 (Maker):** Held by the person who created the market.
   - **Key 2 (Bettor):** Held by the person taking the other side of the bet.
   - **Key 3 (Referee / Oracle):** Held by a neutral third-party node.  
   Any **2 of the 3 keys** are required to move the money. No single person—not even the referee—can steal the funds alone.

2. **Private Networking (I2P + Distributed Directory)**  
   UnfortunateRiver runs over I2P rather than regular IP addresses, so participants connect using `.b32.i2p` addresses. Open markets, referee announcements, votes, and disputes are shared across a peer-to-peer directory (a Kademlia DHT) where every record is cryptographically signed so nobody can forge or overwrite someone else's listing.

3. **Referees (Oracles) With Skin in the Game**  
   Anyone who puts up a **0.50 XMR security deposit** (with a verifiable transaction proof) can register as a referee. Referees earn a **1% fee** from settled bets for judging outcomes honestly. Misbehaving or unresponsive referees can be tracked and slashed from selection.

4. **Flexible Bet Types & Tiny Minimums**  
   - **Minimum bet:** **0.000000000001 XMR** (1 piconero, the smallest possible unit of Monero).
   - **Market types:** Simple **Yes/No** questions, **multi-choice** (categorical) questions, or **numeric range** (scalar) markets where payouts split proportionally based on the final number.

5. **Built-in Safeguards (Disputes, Timeouts & Refunds)**  
   - **Dispute Window (~4.8 hours / 144 Monero blocks):** After referees publish a result, there is a cooling-off period where anyone can submit a signed dispute with evidence before payouts unlock.
   - **Normal Payout:** Both bettors agree on the result and sign the payout (99% to the winner minus the tiny Monero network fee, 1% to the referee).
   - **72-Hour Fallback (2,160 Monero blocks):** If the losing side disappears or refuses to sign, the winner waits 2,160 blocks and asks the referee to co-sign the payout instead.
   - **24-Hour Partial-Funding Refund:** If one person funds the vault and the other never deposits within 24 hours, a background watchtower flags the vault and the referee can co-sign a refund back to the depositor.

## What Happens When You Run It

- **Encrypted Local Identity (`identity.enc`):** On first launch, you pick a data folder (default `./pm_data`) and a password. UnfortunateRiver derives a key with `scrypt` and encrypts your Ed25519 signing keys, persistent `.b32.i2p` address, Monero payout address, known peers, and vault records using `AES-256-GCM`. Writes are atomic, and entering a wrong password will safely abort rather than overwriting your existing keys.
- **Offline Fallback:** If your local I2P router isn't running yet, the app starts in offline mode instead of crashing so you can still inspect state or run checks.
- **Interactive Menu + Optional Local API:** Use the terminal menu to post or search markets, register as a referee, vote, submit disputes, export verifiable JSON settlement receipts, or export an encrypted recovery bundle. You can also pass `--api-addr 127.0.0.1:8080` to expose a local read-only JSON API (`/health`, `/markets`).

## Requirements

- **Go 1.23** or newer
- **monerod** with JSON-RPC enabled (default: `http://127.0.0.1:18081/json_rpc`)
- **monero-wallet-rpc** started with `--wallet-dir` so UnfortunateRiver can create and switch between isolated per-vault wallets (default: `http://127.0.0.1:18082/json_rpc`)
- **I2P router** (`i2pd` or Java I2P) with the **SAMv3** bridge enabled (default: `127.0.0.1:7656`)

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `I2P_SAM_ADDR` | `127.0.0.1:7656` | Address of your local I2P SAMv3 bridge |
| `I2P_BOOTSTRAP_PEERS` | *(empty)* | Comma-separated `.b32.i2p` peer addresses to connect on startup |
| `XMR_WALLET_RPC` | `http://127.0.0.1:18082/json_rpc` | URL for `monero-wallet-rpc` |
| `XMR_DAEMON_RPC` | `http://127.0.0.1:18081/json_rpc` | URL for `monerod` |
| `XMR_RPC_USER` | *(empty)* | Optional HTTP Digest username for Monero RPC |
| `XMR_RPC_PASS` | *(empty)* | Optional HTTP Digest password for Monero RPC |
| `XMR_WALLET_PASS` | *(empty)* | Password used when creating/opening per-vault Monero wallets |

## Build and Run

1. **Install dependencies and build:**
   ```bash
   go mod tidy
   go build -o unfortunate-river main.go
   ```

2. **Run built-in protocol self-tests** (verifies piconero parsing, payout math, and replay protection without needing I2P or Monero running):
   ```bash
   ./unfortunate-river --self-test
   ```

3. **Start the interactive client:**
   ```bash
   ./unfortunate-river
   ```

4. **Start with the optional local HTTP JSON API:**
   ```bash
   ./unfortunate-river --api-addr 127.0.0.1:8080
   ```

## License

MIT

