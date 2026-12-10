# InternetZero
InternetZero is a peer-to-peer prediction market written in Go. It runs over I2P and settles bets in Monero (XMR) using 2-of-3 multisig wallets. There is no central server, no smart contracts, and no pre-funded escrow.
How It Works
When two people take opposite sides of a market, their funds are locked in a shared 2-of-3 Monero multisig address. Three wallets hold one key each:
1. Key A (Bettor): Held by the person taking the bet.
2. Key B (Maker): Held by the person who created the market.
3. Key C (Oracle Pool): Held by an active oracle node, created fresh for that specific vault.
Any two keys are needed to spend the money. Neither the Bettor, the Maker, nor the Oracle Pool can move the funds on their own.
Step by Step
1. Market Setup: The Maker posts a market to the Kademlia DHT with the question, resolution block height, wager amounts, and a reachable Oracle Pool. When a Bettor joins, both sides and the Oracle Pool create an isolated per-vault wallet, exchange multisig setup strings over I2P, and generate one shared Monero address.
2. Funding: Both the Bettor and the Maker send their XMR to the shared address and share their transaction IDs and transaction keys. Each side verifies the other's deposit and confirmations using CheckTxKey.
3. Resolution: After the target block height passes, oracles with at least 10 XMR staked vote Yes or No. Signed votes are collected from the DHT to form a resolution proof tied to the current Monero block height.
4. Normal Payout (Loser and Winner): The losing side builds a payout transaction sending 99% of the pool to the winner and 1% to the Oracle Pool, signs it (1 of 3), and sends it to the winner over I2P. The winner checks the oracle signatures and transaction outputs using DescribeTransfer, adds the second signature (2 of 3), and broadcasts it.
5. Fallback Payout (Winner and Oracle Pool): If the loser disappears or refuses to sign, the winner waits 2,160 Monero blocks (roughly 72 hours) after resolution, builds and signs the same payout transaction (1 of 3), and sends it to the Oracle Pool over I2P. The Oracle Pool checks the block height, signatures, and outputs, adds the second signature (2 of 3), and sends it back for the winner to broadcast.
6. Unfunded Vault Refund: If one side deposits and the other side never sends their share within 24 hours, the depositor can build a refund transaction back to their own address and have the Oracle Pool co-sign it after verifying the other side never funded.
Requirements
Go 1.23 or newer
monerod with JSON-RPC enabled (default https://www.google.com/search?q=http://127.0.0.1:18081/json_rpc)
monero-wallet-rpc started with --wallet-dir so the client can create and switch per-vault wallets (default https://www.google.com/search?q=http://127.0.0.1:18082/json_rpc)
An I2P router (i2pd or Java I2P) with SAMv3 enabled (default 127.0.0.1:7656)
Environment Variables
I2P_SAM_ADDR (default 127.0.0.1:7656): I2P SAMv3 bridge address
XMR_WALLET_RPC (default https://www.google.com/search?q=http://127.0.0.1:18082/json_rpc): monero-wallet-rpc URL
XMR_DAEMON_RPC (default https://www.google.com/search?q=http://127.0.0.1:18081/json_rpc): monerod URL
XMR_RPC_USER (optional): HTTP Digest username for monero-wallet-rpc
XMR_RPC_PASS (optional): HTTP Digest password for monero-wallet-rpc
XMR_WALLET_PASS (optional): Password used for per-vault Monero wallets
Build and Run
go mod tidy
go build -o internetzero main.go
./internetzero
On first run, the program asks for a data directory (default ./pm_data) and a password to encrypt identity.enc, which stores your Ed25519 keys, I2P keys, payout address, markets, and vault records.
License
MIT
