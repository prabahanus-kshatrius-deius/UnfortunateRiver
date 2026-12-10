# InternetZero
InternetZero is a peer-to-peer prediction market written in Go. It runs over the I2P anonymity network and settles bets in Monero (XMR) using isolated 2-of-3 multisig wallets. There is no central server, no smart contract platform, and no shared escrow balance holding everyone's funds together.
What the Program Does
1. Identity and Encrypted Storage
When you start InternetZero, it asks for a data directory (default ./pm_data) and a password. Using scrypt key derivation and AES-GCM encryption, it creates or unlocks an encrypted file called identity.enc. This file stores:
Your Ed25519 keypair, used to sign markets, oracle votes, and resolution proofs.
Your I2P destination keys, used to give your node a persistent .b32.i2p address.
Your Monero payout address (automatically generated as a subaddress if your wallet RPC is connected).
Your list of known I2P peers, active markets, and local multisig vaults.
2. I2P Networking and Kademlia DHT
All communication between users happens over I2P using the local SAMv3 bridge. Nodes connect to each other by .b32.i2p addresses rather than IP addresses. On top of I2P, InternetZero runs a Kademlia-style distributed hash table (DHT) with 160-bit node IDs, rate limiting, and automatic peer expiration. Nodes use this DHT to store and look up markets, vault records, oracle announcements, signed votes, and resolution proofs.
3. Oracle Pools and Heartbeats
Any node with at least 10 XMR can announce itself on the DHT as an oracle pool. Active oracle nodes send periodic heartbeats every 10 minutes so market creators can verify an oracle pool is actually online before creating a market. When a bettor joins a market, the chosen oracle pool creates a fresh, dedicated Monero wallet for that specific bet and provides the third multisig key (Key C).
4. Per-Vault 2-of-3 Multisig Escrow
Instead of trusting one party to hold funds, each bet gets its own isolated Monero wallet and a shared 2-of-3 multisig address controlled by three keys:
Key A (Bettor): Held by the person taking the bet.
Key B (Maker): Held by the person who posted the market.
Key C (Oracle Pool): Held by the oracle pool for that vault only.
Any two of the three keys must sign to move funds out of the vault. No single participant can spend the money alone.
5. Background Watcher
While the program is running, a background watcher checks active vaults every 2 minutes to export and import multisig key images and keep wallet state in sync.
How a Bet Moves From Start to Finish
1. Posting and Joining a Market
The Maker posts a market to the DHT with the question, resolution criteria, their side (Yes or No), the Monero block height when the market can be resolved, the wager amounts (minimum 0.01 XMR), and a live oracle pool. When a Bettor joins, the Bettor, Maker, and Oracle Pool each run PrepareMultisig, MakeMultisig, and FinalizeMultisig in isolated per-vault wallets over I2P until all three arrive at the same shared Monero vault address.
2. Funding and Verification
Both the Bettor and the Maker send their XMR to the shared vault address and share their transaction ID and transaction key (TxKey). The program calls CheckTxKey on the Monero wallet RPC to verify that each specific party actually sent their required amount and that it has enough confirmations (3 blocks for bets under 1 XMR, or 10 blocks for bets of 1 XMR or more). Once both deposits are verified, the vault is marked locked.
3. Resolution
Once the target Monero block height is reached, oracle nodes vote Yes or No by signing their vote with their Ed25519 key and publishing it to the DHT. Validated votes are tallied into a signed ResolutionProof that records the winning outcome and the Monero block height at resolution time.
4. Normal Payout (Loser and Winner)
In the normal case, the losing side builds a payout transaction sending 99% of the vault total to the winner and 1% to the oracle pool, signs it (1 of 3), and sends it directly to the winner over I2P with a fresh replay-protection nonce. The winner verifies the resolution proof and inspects the raw transaction outputs with DescribeTransfer to make sure the amounts and addresses match. If everything checks out, the winner adds the second signature (2 of 3) and broadcasts the transaction to the Monero network.
5. Fallback Payout (Winner and Oracle Pool)
If the loser disappears or refuses to cooperate, the winner waits 2,160 Monero blocks (roughly 72 hours) after the resolution block height. The winner then builds and signs the same 99% / 1% payout transaction (1 of 3) and sends it to the oracle pool over I2P. The oracle pool checks that 2,160 blocks have passed, verifies the resolution proof and transaction outputs, adds the second signature (2 of 3), and returns it so the winner can broadcast it.
6. Partial-Funding Refund
If one party deposits into the vault and the other party never sends their share within 24 hours, the depositor can build a refund transaction returning their own deposit to their payout address. After confirming the 24-hour deadline passed and the other party never funded, the oracle pool co-signs the refund.
Interactive Menu
When running, the command-line menu lets you:
Post a new market and verify a live oracle pool
Browse open markets on the DHT
Join a market and create an isolated 2-of-3 vault
Verify deposits using CheckTxKey
Vote on an outcome and publish a ResolutionProof
Settle a payout through the normal path (loser to winner)
Claim a fallback payout after the 2,160-block timeout
Claim a partial-funding refund after the 24-hour timeout
View your active markets and vaults
Announce your node as an oracle pool
View your public key, I2P address, payout address, and Monero balance
Add I2P peers and check DHT and Monero node status
Requirements
Go 1.23 or newer
monerod with JSON-RPC enabled (default https://www.google.com/search?q=http://127.0.0.1:18081/json_rpc)
monero-wallet-rpc started with --wallet-dir so the program can create and switch per-vault wallets (default https://www.google.com/search?q=http://127.0.0.1:18082/json_rpc)
An I2P router (i2pd or Java I2P) with SAMv3 enabled (default 127.0.0.1:7656)
Environment Variables
I2P_SAM_ADDR (default 127.0.0.1:7656): I2P SAMv3 bridge address
XMR_WALLET_RPC (default https://www.google.com/search?q=http://127.0.0.1:18082/json_rpc): monero-wallet-rpc URL
XMR_DAEMON_RPC (default https://www.google.com/search?q=http://127.0.0.1:18081/json_rpc): monerod URL
XMR_RPC_USER (optional): HTTP Digest username for monero-wallet-rpc
XMR_RPC_PASS (optional): HTTP Digest password for monero-wallet-rpc
XMR_WALLET_PASS (optional): Password used when creating or opening per-vault Monero wallets
Build and Run
go mod tidy
go build -o internetzero main.go
./internetzero
License
MIT
