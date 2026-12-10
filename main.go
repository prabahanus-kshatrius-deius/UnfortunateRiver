```go
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gabstv/httpdigest"
	sam3 "github.com/go-i2p/go-sam-go"
	"github.com/go-i2p/i2pkeys"
	"gitlab.com/moneropay/go-monero/walletrpc"
	"golang.org/x/crypto/scrypt"
)

// Protocol & Economic Constants
const (
	GenesisHash = "740cb5dbb3b0fabecc7d7ddb58855838460482bc9b8faec461f4f02a53d12013"

	OracleFeePercent = 1 // 1% fee baked directly into payout transaction for Oracle Pool

	MultisigThreshold = 2 // 2-of-3 multisig: Key A (Bettor), Key B (Maker), Key C (Oracle Pool)
	MultisigTotalKeys = 3

	MinBetSizePiconero          = 10000000000    // 0.01 XMR
	MinOracleStakePiconero      = 10000000000000 // 10 XMR
	ConfirmationAmountThreshold = 1000000000000  // 1 XMR

	ConfirmationThresholdSmall = 3
	ConfirmationThresholdLarge = 10

	FallbackTimeoutBlocks = 2160 // ~72 hours at ~2 min/block on Monero
	FundingTimeoutHours   = 24   // Partial-funding refund unlocks after 24h if counterparty flakes
	NonceReplayWindow     = 15 * time.Minute

	KademliaBucketSize = 20
	KademliaAlpha      = 3
	NodeIDBits         = 160

	PeerTTL             = 1 * time.Hour
	PeerCleanupInterval = 10 * time.Minute
	RateLimitInterval   = 1 * time.Second
	RateLimitMaxQueries = 10

	HeartbeatInterval = 10 * time.Minute
	HeartbeatTTL      = 1 * time.Hour
	WatcherInterval   = 2 * time.Minute

	MinOraclesRequired = 3
	MaxOraclesRequired = 5

	MoneroRPCTimeout = 30 * time.Second

	DefaultSAMAddress       = "127.0.0.1:7656"
	DefaultWalletRPCAddress = "http://127.0.0.1:18082/json_rpc"
	DefaultDaemonRPCAddress = "http://127.0.0.1:18081/json_rpc"
)

var b32Regex = regexp.MustCompile(`^[a-z2-7]{52,56}\.b32\.i2p$`)

// ============================================================================
// Cryptography & Identity Persistence
// ============================================================================

type CryptoHelper struct {
	password []byte
	salt     []byte
}

func NewCryptoHelper(password string) (*CryptoHelper, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	return &CryptoHelper{
		password: []byte(password),
		salt:     salt,
	}, nil
}

func NewCryptoHelperWithSalt(password string, salt []byte) *CryptoHelper {
	return &CryptoHelper{
		password: []byte(password),
		salt:     salt,
	}
}

func (c *CryptoHelper) deriveKey() ([]byte, error) {
	return scrypt.Key(c.password, c.salt, 32768, 8, 1, 32)
}

func (c *CryptoHelper) Encrypt(plaintext []byte) ([]byte, error) {
	key, err := c.deriveKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return append(c.salt, ciphertext...), nil
}

func (c *CryptoHelper) Decrypt(data []byte) ([]byte, error) {
	if len(data) < 32 {
		return nil, fmt.Errorf("encrypted data too short")
	}
	c.salt = data[:32]
	ciphertext := data[32:]

	key, err := c.deriveKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, enc := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, enc, nil)
}

type PersistedIdentity struct {
	PublicKeyHex  string          `json:"public_key_hex"`
	PrivateKeyHex string          `json:"private_key_hex"`
	I2PAddr       string          `json:"i2p_addr"`
	I2PKeysBoth   string          `json:"i2p_keys_both"`
	PayoutAddress string          `json:"payout_address"`
	IsOracle      bool            `json:"is_oracle"`
	OracleStake   uint64          `json:"oracle_stake"`
	ActiveMarkets []Market        `json:"active_markets"`
	Vaults        []MultisigVault `json:"vaults"`
	KnownPeers    []string        `json:"known_peers"`
	CreatedAt     time.Time       `json:"created_at"`
}

func LoadIdentity(dataDir, password string) (*PersistedIdentity, *CryptoHelper, error) {
	path := filepath.Join(dataDir, "identity.enc")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) < 32 {
		return nil, nil, fmt.Errorf("corrupt identity file")
	}
	helper := NewCryptoHelperWithSalt(password, raw[:32])
	plaintext, err := helper.Decrypt(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decrypt identity (wrong password?): %w", err)
	}
	var id PersistedIdentity
	if err := json.Unmarshal(plaintext, &id); err != nil {
		return nil, nil, fmt.Errorf("failed to parse identity: %w", err)
	}
	return &id, helper, nil
}

func SaveIdentity(dataDir string, id *PersistedIdentity, helper *CryptoHelper) error {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	plaintext, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	encrypted, err := helper.Encrypt(plaintext)
	if err != nil {
		return err
	}
	path := filepath.Join(dataDir, "identity.enc")
	return os.WriteFile(path, encrypted, 0600)
}

func CreateNewIdentity(password string) (*PersistedIdentity, *CryptoHelper, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	helper, err := NewCryptoHelper(password)
	if err != nil {
		return nil, nil, err
	}
	id := &PersistedIdentity{
		PublicKeyHex:  hex.EncodeToString(pub),
		PrivateKeyHex: hex.EncodeToString(priv),
		ActiveMarkets: []Market{},
		Vaults:        []MultisigVault{},
		KnownPeers:    []string{},
		CreatedAt:     time.Now().UTC(),
	}
	return id, helper, nil
}

// ============================================================================
// Domain Models (Per-Vault 2-of-3 Multisig Escrow & Resolution)
// ============================================================================

type OraclePoolInfo struct {
	PubKey        string    `json:"pub_key"`
	I2PAddress    string    `json:"i2p_address"`
	PayoutAddress string    `json:"payout_address"` // Receives 1% oracle fee in payout tx
	StakeAmount   uint64    `json:"stake_amount"`
	LastSeen      time.Time `json:"last_seen"`
	Online        bool      `json:"online"`
	Signature     string    `json:"signature"`
}

type Market struct {
	ID                    string    `json:"id"`
	CreatorPubKey         string    `json:"creator_pub_key"`
	CreatorI2P            string    `json:"creator_i2p"`
	CreatorPayoutAddr     string    `json:"creator_payout_addr"`
	MakerSide             string    `json:"maker_side"` // "Yes" or "No"
	Question              string    `json:"question"`
	Description           string    `json:"description"`
	ResolutionBlockHeight uint64    `json:"resolution_block_height"`
	BettorWagerPiconero   uint64    `json:"bettor_wager_piconero"`
	MakerCounterPiconero  uint64    `json:"maker_counter_piconero"`
	OraclePoolI2P         string    `json:"oracle_pool_i2p"`
	OraclePoolPubKey      string    `json:"oracle_pool_pub_key"`
	OraclePoolPayoutAddr  string    `json:"oracle_pool_payout_addr"`
	BackupOracleI2Ps      []string  `json:"backup_oracle_i2ps,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	Status                string    `json:"status"` // open, locked, resolved, settled, refunded
	Signature             string    `json:"signature"`
}

// MultisigVault represents an isolated per-vault 2-of-3 Monero multisig escrow.
// Each vault uses dedicated wallet files (vault_<VaultID>) so multiple markets run concurrently.
type MultisigVault struct {
	VaultID              string    `json:"vault_id"`
	MarketID             string    `json:"market_id"`
	WalletName           string    `json:"wallet_name"` // Isolated per-vault Monero wallet filename
	BettorPubKey         string    `json:"bettor_pub_key"`
	BettorI2P            string    `json:"bettor_i2p"`
	BettorPayoutAddr     string    `json:"bettor_payout_addr"`
	BettorSide           string    `json:"bettor_side"`
	BettorMultisigInfo   string    `json:"bettor_multisig_info"`
	MakerMultisigInfo    string    `json:"maker_multisig_info"`
	OracleMultisigInfo   string    `json:"oracle_multisig_info"`
	Round2BettorInfo     string    `json:"round2_bettor_info,omitempty"`
	Round2MakerInfo      string    `json:"round2_maker_info,omitempty"`
	Round2OracleInfo     string    `json:"round2_oracle_info,omitempty"`
	SharedVaultAddress   string    `json:"shared_vault_address"`
	BettorFunded         bool      `json:"bettor_funded"`
	BettorTxID           string    `json:"bettor_tx_id,omitempty"`
	BettorTxKey          string    `json:"bettor_tx_key,omitempty"`
	MakerFunded          bool      `json:"maker_funded"`
	MakerTxID            string    `json:"maker_tx_id,omitempty"`
	MakerTxKey           string    `json:"maker_tx_key,omitempty"`
	BettorWagerPiconero  uint64    `json:"bettor_wager_piconero"`
	MakerCounterPiconero uint64    `json:"maker_counter_piconero"`
	FundingDeadline      time.Time `json:"funding_deadline"`
	Status               string    `json:"status"` // setup, finalizing, funding, locked, settled, refunded
	SettlementTxHash     string    `json:"settlement_tx_hash,omitempty"`
	CreatedAt            time.Time `json:"created_at"`
}

type OracleVote struct {
	MarketID  string    `json:"market_id"`
	OraclePub string    `json:"oracle_pub"`
	OracleI2P string    `json:"oracle_i2p"`
	Outcome   string    `json:"outcome"` // "Yes" or "No"
	VotedAt   time.Time `json:"voted_at"`
	Signature string    `json:"signature"`
}

func (v OracleVote) CanonicalBytes() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%d", v.MarketID, v.OraclePub, v.Outcome, v.VotedAt.Unix()))
}

// ResolutionProof anchors resolution to Monero block height for clock-independent 72h fallback.
type ResolutionProof struct {
	MarketID            string       `json:"market_id"`
	FinalOutcome        string       `json:"final_outcome"` // "Yes" or "No"
	ResolvedBlockHeight uint64       `json:"resolved_block_height"`
	ResolvedAt          time.Time    `json:"resolved_at"`
	Votes               []OracleVote `json:"votes"`
	OraclePubKey        string       `json:"oracle_pub_key"`
	Signature           string       `json:"signature"`
}

// PayoutPackage carries a replay-protected, 1-of-3 signed multisig tx over I2P.
type PayoutPackage struct {
	MarketID      string          `json:"market_id"`
	VaultID       string          `json:"vault_id"`
	Nonce         string          `json:"nonce"`
	Timestamp     time.Time       `json:"timestamp"`
	TxDataHex     string          `json:"tx_data_hex"`
	ExportedInfo  string          `json:"exported_info"`
	WinnerAddress string          `json:"winner_address"`
	WinnerAmount  uint64          `json:"winner_amount"`
	OracleAddress string          `json:"oracle_address"`
	OracleAmount  uint64          `json:"oracle_amount"`
	Proof         ResolutionProof `json:"proof"`
	SignerRole    string          `json:"signer_role"` // "loser", "winner_fallback", "refund"
	SenderPubKey  string          `json:"sender_pub_key"`
	Signature     string          `json:"signature"`
	SignedTxHex   string          `json:"signed_tx_hex,omitempty"`
}

type DepositProof struct {
	VaultID string `json:"vault_id"`
	Role    string `json:"role"` // "bettor" or "maker"
	TxID    string `json:"tx_id"`
	TxKey   string `json:"tx_key"`
}

// ============================================================================
// Utility, Nonce & Signature Helpers
// ============================================================================

func sha256Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sha256HashToID(input string) [20]byte {
	sum := sha256.Sum256([]byte(input))
	var id [20]byte
	copy(id[:], sum[:20])
	return id
}

func randomNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isValidI2PAddress(addr string) bool {
	addr = strings.TrimSpace(addr)
	if b32Regex.MatchString(addr) {
		return true
	}
	if len(addr) >= 500 && !strings.ContainsAny(addr, " \t\n\r") {
		if _, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.ReplaceAll(addr, "-", "+"), "~", "/")); err == nil {
			return true
		}
	}
	return false
}

func signData(privHex string, payload []byte) (string, error) {
	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		return "", err
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid private key length")
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), payload)
	return hex.EncodeToString(sig), nil
}

func verifySignature(pubHex string, payload []byte, sigHex string) bool {
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubBytes), payload, sigBytes)
}

type NonceTracker struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewNonceTracker() *NonceTracker {
	return &NonceTracker{seen: make(map[string]time.Time)}
}

func (n *NonceTracker) CheckAndMark(nonce string, ts time.Time) bool {
	if nonce == "" || time.Since(ts) > NonceReplayWindow || time.Until(ts) > NonceReplayWindow {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, t := range n.seen {
		if time.Since(t) > NonceReplayWindow {
			delete(n.seen, k)
		}
	}
	if _, exists := n.seen[nonce]; exists {
		return false
	}
	n.seen[nonce] = ts
	return true
}

// ============================================================================
// Kademlia DHT & Session State
// ============================================================================

type PeerNode struct {
	ID         [20]byte  `json:"id"`
	I2PAddress string    `json:"i2p_address"`
	LastSeen   time.Time `json:"last_seen"`
}

func (p *PeerNode) Distance(target [20]byte) *big.Int {
	var xor [20]byte
	for i := 0; i < 20; i++ {
		xor[i] = p.ID[i] ^ target[i]
	}
	return new(big.Int).SetBytes(xor[:])
}

type KBucket struct {
	mu    sync.RWMutex
	peers []*PeerNode
	max   int
}

func NewKBucket(size int) *KBucket {
	return &KBucket{
		peers: make([]*PeerNode, 0, size),
		max:   size,
	}
}

func (b *KBucket) Add(peer *PeerNode) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for i, existing := range b.peers {
		if existing.ID == peer.ID {
			existing.LastSeen = time.Now().UTC()
			existing.I2PAddress = peer.I2PAddress
			b.peers = append(b.peers[:i], b.peers[i+1:]...)
			b.peers = append(b.peers, existing)
			return
		}
	}
	if len(b.peers) < b.max {
		b.peers = append(b.peers, peer)
		return
	}
	if time.Since(b.peers[0].LastSeen) > PeerTTL {
		b.peers = append(b.peers[1:], peer)
	}
}

func (b *KBucket) GetClosest(target [20]byte, count int) []*PeerNode {
	b.mu.RLock()
	defer b.mu.RUnlock()

	cp := make([]*PeerNode, len(b.peers))
	copy(cp, b.peers)
	sort.Slice(cp, func(i, j int) bool {
		return cp[i].Distance(target).Cmp(cp[j].Distance(target)) < 0
	})
	if len(cp) > count {
		return cp[:count]
	}
	return cp
}

func (b *KBucket) Len() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.peers)
}

func (b *KBucket) RemoveStalePeers(ttl time.Duration) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	kept := make([]*PeerNode, 0, len(b.peers))
	removed := 0
	for _, p := range b.peers {
		if time.Since(p.LastSeen) <= ttl {
			kept = append(kept, p)
		} else {
			removed++
		}
	}
	b.peers = kept
	return removed
}

type RateLimiter struct {
	mu       sync.Mutex
	requests map[string][]time.Time
	interval time.Duration
	max      int
}

func NewRateLimiter(interval time.Duration, max int) *RateLimiter {
	return &RateLimiter{
		requests: make(map[string][]time.Time),
		interval: interval,
		max:      max,
	}
}

func (r *RateLimiter) Allow(peer string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-r.interval)
	times := r.requests[peer]
	filtered := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			filtered = append(filtered, t)
		}
	}
	if len(filtered) >= r.max {
		r.requests[peer] = filtered
		return false
	}
	r.requests[peer] = append(filtered, now)
	return true
}

type SessionData struct {
	mu      sync.RWMutex
	kvStore map[string][]byte
}

func NewSessionData() *SessionData {
	return &SessionData{
		kvStore: make(map[string][]byte),
	}
}

func (s *SessionData) StoreValue(key string, val []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]byte, len(val))
	copy(cp, val)
	s.kvStore[key] = cp
}

func (s *SessionData) GetValue(key string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	val, ok := s.kvStore[key]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, true
}

func (s *SessionData) GetValuesWithPrefix(prefix string) map[string][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	res := make(map[string][]byte)
	for k, v := range s.kvStore {
		if strings.HasPrefix(k, prefix) {
			cp := make([]byte, len(v))
			copy(cp, v)
			res[k] = cp
		}
	}
	return res
}

type DHTMessage struct {
	Type    string            `json:"type"`
	Sender  string            `json:"sender"`
	Key     string            `json:"key,omitempty"`
	Value   []byte            `json:"value,omitempty"`
	Items   map[string][]byte `json:"items,omitempty"`
	Target  [20]byte          `json:"target,omitempty"`
	Peers   []*PeerNode       `json:"peers,omitempty"`
	Found   bool              `json:"found,omitempty"`
	Error   string            `json:"error,omitempty"`
	Genesis string            `json:"genesis"`
	Payload json.RawMessage   `json:"payload,omitempty"`
}

type KademliaDHT struct {
	selfID         [20]byte
	selfAddr       string
	buckets        [NodeIDBits]*KBucket
	session        *SessionData
	network        *I2PNetwork
	rateLimiter    *RateLimiter
	customHandlers map[string]func(DHTMessage) DHTMessage
	mu             sync.RWMutex
	stopCh         chan struct{}
	wg             sync.WaitGroup
}

func NewKademliaDHT(selfAddr string, session *SessionData, network *I2PNetwork) *KademliaDHT {
	dht := &KademliaDHT{
		selfID:         sha256HashToID(selfAddr),
		selfAddr:       selfAddr,
		session:        session,
		network:        network,
		rateLimiter:    NewRateLimiter(RateLimitInterval, RateLimitMaxQueries),
		customHandlers: make(map[string]func(DHTMessage) DHTMessage),
		stopCh:         make(chan struct{}),
	}
	for i := 0; i < NodeIDBits; i++ {
		dht.buckets[i] = NewKBucket(KademliaBucketSize)
	}
	return dht
}

func (d *KademliaDHT) RegisterHandler(msgType string, fn func(DHTMessage) DHTMessage) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.customHandlers[msgType] = fn
}

func (d *KademliaDHT) Start() {
	d.wg.Add(1)
	go d.cleanupLoop()
}

func (d *KademliaDHT) Stop() {
	close(d.stopCh)
	d.wg.Wait()
}

func (d *KademliaDHT) cleanupLoop() {
	defer d.wg.Done()
	ticker := time.NewTicker(PeerCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			for _, b := range d.buckets {
				b.RemoveStalePeers(PeerTTL)
			}
		}
	}
}

func (d *KademliaDHT) getBucketIndex(target [20]byte) int {
	for i := 0; i < 20; i++ {
		xor := d.selfID[i] ^ target[i]
		if xor == 0 {
			continue
		}
		for bit := 7; bit >= 0; bit-- {
			if (xor & (1 << uint(bit))) != 0 {
				idx := i*8 + (7 - bit)
				if idx >= NodeIDBits {
					return NodeIDBits - 1
				}
				return idx
			}
		}
	}
	return NodeIDBits - 1
}

func (d *KademliaDHT) AddPeer(addr string) error {
	if !isValidI2PAddress(addr) {
		return fmt.Errorf("invalid I2P address: %s", addr)
	}
	if addr == d.selfAddr {
		return nil
	}
	node := &PeerNode{
		ID:         sha256HashToID(addr),
		I2PAddress: addr,
		LastSeen:   time.Now().UTC(),
	}
	idx := d.getBucketIndex(node.ID)
	d.buckets[idx].Add(node)
	return nil
}

func (d *KademliaDHT) FindClosest(target [20]byte, count int) []*PeerNode {
	var all []*PeerNode
	for _, b := range d.buckets {
		all = append(all, b.GetClosest(target, count)...)
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].Distance(target).Cmp(all[j].Distance(target)) < 0
	})
	if len(all) > count {
		return all[:count]
	}
	return all
}

func (d *KademliaDHT) GetPeerCount() int {
	total := 0
	for _, b := range d.buckets {
		total += b.Len()
	}
	return total
}

func (d *KademliaDHT) PingPeer(peerAddr string) error {
	resp, err := d.SendDirect(peerAddr, DHTMessage{Type: "PING"})
	if err != nil {
		return err
	}
	if resp.Type != "PONG" {
		return fmt.Errorf("unexpected ping response: %s", resp.Type)
	}
	return nil
}

func (d *KademliaDHT) SendDirect(peerAddr string, msg DHTMessage) (*DHTMessage, error) {
	if d.network == nil {
		return nil, fmt.Errorf("I2P network not initialized")
	}
	msg.Sender = d.selfAddr
	msg.Genesis = GenesisHash

	conn, err := d.network.DialPeer(peerAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	if err := json.NewEncoder(conn).Encode(msg); err != nil {
		return nil, err
	}
	var resp DHTMessage
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, err
	}
	if resp.Genesis != GenesisHash {
		return nil, fmt.Errorf("genesis hash mismatch")
	}
	return &resp, nil
}

func (d *KademliaDHT) StoreValue(key string, val []byte) {
	d.session.StoreValue(key, val)
	target := sha256HashToID(key)
	closest := d.FindClosest(target, KademliaAlpha)
	for _, peer := range closest {
		go func(addr string) {
			_, _ = d.SendDirect(addr, DHTMessage{
				Type:  "STORE",
				Key:   key,
				Value: val,
			})
		}(peer.I2PAddress)
	}
}

func (d *KademliaDHT) GetValue(key string) ([]byte, bool) {
	if val, ok := d.session.GetValue(key); ok {
		return val, true
	}
	target := sha256HashToID(key)
	closest := d.FindClosest(target, KademliaAlpha)
	for _, peer := range closest {
		resp, err := d.SendDirect(peer.I2PAddress, DHTMessage{
			Type: "GET",
			Key:  key,
		})
		if err == nil && resp.Found && len(resp.Value) > 0 {
			d.session.StoreValue(key, resp.Value)
			return resp.Value, true
		}
	}
	return nil, false
}

// GetValuesWithPrefix merges local SessionData with remote peer prefix queries (fixes local-only DHT read).
func (d *KademliaDHT) GetValuesWithPrefix(prefix string) map[string][]byte {
	merged := d.session.GetValuesWithPrefix(prefix)
	peers := d.FindClosest(sha256HashToID(prefix), KademliaAlpha)
	for _, peer := range peers {
		resp, err := d.SendDirect(peer.I2PAddress, DHTMessage{
			Type: "GET_PREFIX",
			Key:  prefix,
		})
		if err == nil && len(resp.Items) > 0 {
			for k, v := range resp.Items {
				if _, exists := merged[k]; !exists {
					merged[k] = v
					d.session.StoreValue(k, v)
				}
			}
		}
	}
	return merged
}

func (d *KademliaDHT) HandleConnection(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))

	var msg DHTMessage
	if err := json.NewDecoder(conn).Decode(&msg); err != nil {
		return
	}
	if msg.Genesis != GenesisHash {
		return
	}
	if msg.Sender != "" && !d.rateLimiter.Allow(msg.Sender) {
		return
	}
	if msg.Sender != "" {
		_ = d.AddPeer(msg.Sender)
	}

	d.mu.RLock()
	handler, hasCustom := d.customHandlers[msg.Type]
	d.mu.RUnlock()

	if hasCustom {
		resp := handler(msg)
		resp.Sender = d.selfAddr
		resp.Genesis = GenesisHash
		_ = json.NewEncoder(conn).Encode(resp)
		return
	}

	resp := DHTMessage{
		Sender:  d.selfAddr,
		Genesis: GenesisHash,
	}

	switch msg.Type {
	case "PING":
		resp.Type = "PONG"
	case "FIND_NODE":
		resp.Type = "FIND_NODE_RESP"
		resp.Peers = d.FindClosest(msg.Target, KademliaBucketSize)
	case "STORE":
		if msg.Key != "" && len(msg.Value) > 0 {
			d.session.StoreValue(msg.Key, msg.Value)
		}
		resp.Type = "STORE_ACK"
	case "GET":
		resp.Type = "GET_RESP"
		if val, ok := d.session.GetValue(msg.Key); ok {
			resp.Found = true
			resp.Value = val
		}
	case "GET_PREFIX":
		resp.Type = "GET_PREFIX_RESP"
		resp.Items = d.session.GetValuesWithPrefix(msg.Key)
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

// ============================================================================
// I2P Network (github.com/go-i2p/go-sam-go & github.com/go-i2p/i2pkeys)
// ============================================================================

type I2PNetwork struct {
	sam      *sam3.SAM
	session  *sam3.StreamSession
	keys     i2pkeys.I2PKeys
	listener net.Listener
	mu       sync.Mutex
	stopped  bool
}

func NewI2PNetwork(samAddr, sessionID string, savedKeysBoth string) (*I2PNetwork, error) {
	if samAddr == "" {
		samAddr = DefaultSAMAddress
	}
	sam, err := sam3.NewSAM(samAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to I2P SAM bridge at %s: %w", samAddr, err)
	}

	var keys i2pkeys.I2PKeys
	if savedKeysBoth != "" {
		parts := strings.SplitN(savedKeysBoth, "|", 2)
		if len(parts) == 2 {
			keys = i2pkeys.NewKeys(i2pkeys.I2PAddr(parts[0]), parts[1])
		} else {
			keys, err = sam.NewKeys()
			if err != nil {
				sam.Close()
				return nil, fmt.Errorf("failed to generate I2P keys: %w", err)
			}
		}
	} else {
		keys, err = sam.NewKeys()
		if err != nil {
			sam.Close()
			return nil, fmt.Errorf("failed to generate I2P keys: %w", err)
		}
	}

	options := []string{
		"inbound.length=3",
		"outbound.length=3",
		"inbound.quantity=3",
		"outbound.quantity=3",
	}

	session, err := sam.NewStreamSession(sessionID, keys, options)
	if err != nil {
		sam.Close()
		return nil, fmt.Errorf("failed to create I2P stream session: %w", err)
	}

	return &I2PNetwork{
		sam:     sam,
		session: session,
		keys:    keys,
	}, nil
}

func (i *I2PNetwork) GetDestination() string {
	return i.session.Addr().String()
}

func (i *I2PNetwork) GetBase32Address() string {
	return i.session.Addr().Base32()
}

func (i *I2PNetwork) ExportKeys() string {
	return i.keys.Addr().String() + "|" + i.keys.String()
}

func (i *I2PNetwork) DialPeer(destination string) (net.Conn, error) {
	return i.session.Dial(destination)
}

func (i *I2PNetwork) StartListener(handler func(net.Conn)) error {
	ln, err := i.session.Listen()
	if err != nil {
		return fmt.Errorf("failed to listen on I2P session: %w", err)
	}
	i.mu.Lock()
	i.listener = ln
	i.mu.Unlock()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				i.mu.Lock()
				stopped := i.stopped
				i.mu.Unlock()
				if stopped {
					return
				}
				continue
			}
			go handler(conn)
		}
	}()
	return nil
}

func (i *I2PNetwork) Stop() {
	i.mu.Lock()
	i.stopped = true
	ln := i.listener
	i.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	if i.session != nil {
		_ = i.session.Close()
	}
	if i.sam != nil {
		_ = i.sam.Close()
	}
}

// ============================================================================
// Monero Per-Vault 2-of-3 Multisig Client (gitlab.com/moneropay/go-monero/walletrpc)
// ============================================================================

type MoneroClient struct {
	mu             sync.Mutex
	client         *walletrpc.Client
	daemonRPCURL   string
	walletPassword string
	activeWallet   string
	httpClient     *http.Client
}

func NewMoneroClient(walletRPCURL, daemonRPCURL, username, password, walletPassword string) (*MoneroClient, error) {
	if walletRPCURL == "" {
		walletRPCURL = DefaultWalletRPCAddress
	}
	if daemonRPCURL == "" {
		daemonRPCURL = DefaultDaemonRPCAddress
	}

	httpClient := &http.Client{Timeout: MoneroRPCTimeout}
	if username != "" || password != "" {
		httpClient.Transport = httpdigest.New(username, password)
	}

	client := walletrpc.New(walletrpc.Config{
		Address: walletRPCURL,
		Client:  httpClient,
	})

	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	if _, err := client.GetBalance(ctx, &walletrpc.GetBalanceRequest{AccountIndex: 0}); err != nil {
		return nil, fmt.Errorf("failed to connect to monero-wallet-rpc: %w", err)
	}

	return &MoneroClient{
		client:         client,
		daemonRPCURL:   daemonRPCURL,
		walletPassword: walletPassword,
		httpClient:     &http.Client{Timeout: MoneroRPCTimeout},
	}, nil
}

// EnsureVaultWallet opens or creates an isolated wallet file per VaultID so concurrent markets never collide.
func (m *MoneroClient) EnsureVaultWallet(walletName string) error {
	if walletName == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.activeWallet == walletName {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	_ = m.client.CloseWallet(ctx)

	err := m.client.OpenWallet(ctx, &walletrpc.OpenWalletRequest{
		Filename: walletName,
		Password: m.walletPassword,
	})
	if err != nil {
		err = m.client.CreateWallet(ctx, &walletrpc.CreateWalletRequest{
			Filename: walletName,
			Password: m.walletPassword,
			Language: "English",
		})
		if err != nil {
			return fmt.Errorf("failed to open or create vault wallet %s: %w", walletName, err)
		}
	}
	m.activeWallet = walletName
	return nil
}

func (m *MoneroClient) GetBalance() (total uint64, unlocked uint64, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.GetBalance(ctx, &walletrpc.GetBalanceRequest{AccountIndex: 0})
	if err != nil {
		return 0, 0, err
	}
	return resp.Balance, resp.UnlockedBalance, nil
}

func (m *MoneroClient) GenerateSubaddress(accountIndex uint64, label string) (string, uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.CreateAddress(ctx, &walletrpc.CreateAddressRequest{
		AccountIndex: accountIndex,
		Label:        label,
	})
	if err != nil {
		return "", 0, err
	}
	return resp.Address, resp.AddressIndex, nil
}

func (m *MoneroClient) IsMultisig(walletName string) (*walletrpc.IsMultisigResponse, error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()
	return m.client.IsMultisig(ctx)
}

func (m *MoneroClient) PrepareMultisig(walletName string) (string, error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.PrepareMultisig(ctx)
	if err != nil {
		return "", fmt.Errorf("PrepareMultisig failed: %w", err)
	}
	return resp.MultisigInfo, nil
}

func (m *MoneroClient) Make2of3Multisig(walletName, peerInfo1, peerInfo2 string) (address string, extraRoundInfo string, err error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.MakeMultisig(ctx, &walletrpc.MakeMultisigRequest{
		MultisigInfo: []string{peerInfo1, peerInfo2},
		Threshold:    MultisigThreshold,
		Password:     m.walletPassword,
	})
	if err != nil {
		return "", "", fmt.Errorf("MakeMultisig failed: %w", err)
	}
	return resp.Address, resp.MultisigInfo, nil
}

func (m *MoneroClient) FinalizeMultisig(walletName string, peerExtraInfos []string) (string, error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.FinalizeMultisig(ctx, &walletrpc.FinalizeMultisigRequest{
		MultisigInfo: peerExtraInfos,
		Password:     m.walletPassword,
	})
	if err != nil {
		return "", fmt.Errorf("FinalizeMultisig failed: %w", err)
	}
	return resp.Address, nil
}

func (m *MoneroClient) ExportMultisigInfo(walletName string) (string, error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.ExportMultisigInfo(ctx)
	if err != nil {
		return "", fmt.Errorf("ExportMultisigInfo failed: %w", err)
	}
	return resp.Info, nil
}

func (m *MoneroClient) ImportMultisigInfo(walletName string, infos []string) (uint64, error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.ImportMultisigInfo(ctx, &walletrpc.ImportMultisigInfoRequest{
		Info: infos,
	})
	if err != nil {
		return 0, fmt.Errorf("ImportMultisigInfo failed: %w", err)
	}
	return resp.NOutputs, nil
}

// VerifyPartyDeposit uses CheckTxKey to cryptographically prove which party funded the vault.
func (m *MoneroClient) VerifyPartyDeposit(txid, txKey, vaultAddress string, expectedMin uint64) (bool, uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.CheckTxKey(ctx, &walletrpc.CheckTxKeyRequest{
		Txid:    txid,
		TxKey:   txKey,
		Address: vaultAddress,
	})
	if err != nil {
		return false, 0, fmt.Errorf("CheckTxKey failed: %w", err)
	}

	reqConf := uint64(ConfirmationThresholdSmall)
	if resp.Received >= ConfirmationAmountThreshold {
		reqConf = ConfirmationThresholdLarge
	}
	if resp.InPool || resp.Confirmations < reqConf {
		return false, resp.Received, nil
	}
	return resp.Received >= expectedMin, resp.Received, nil
}

func (m *MoneroClient) GetTxKey(txid string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.GetTxKey(ctx, &walletrpc.GetTxKeyRequest{Txid: txid})
	if err != nil {
		return "", err
	}
	return resp.TxKey, nil
}

func (m *MoneroClient) CheckVaultFunding(walletName, vaultAddress string, minTotalAmount uint64) (confirmedAmount uint64, funded bool, err error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return 0, false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.GetTransfers(ctx, &walletrpc.GetTransfersRequest{
		In:           true,
		AccountIndex: 0,
	})
	if err != nil {
		return 0, false, err
	}

	var total uint64
	for _, tx := range resp.In {
		if tx.Address == vaultAddress {
			reqConf := uint64(ConfirmationThresholdSmall)
			if tx.Amount >= ConfirmationAmountThreshold {
				reqConf = ConfirmationThresholdLarge
			}
			if tx.Confirmations >= reqConf {
				total += tx.Amount
			}
		}
	}
	return total, total >= minTotalAmount, nil
}

func (m *MoneroClient) CreateMultisigPayoutTx(walletName string, destinations []walletrpc.Destination) (string, error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.Transfer(ctx, &walletrpc.TransferRequest{
		Destinations: destinations,
		AccountIndex: 0,
		Priority:     walletrpc.PriorityUnimportant,
		DoNotRelay:   true,
	})
	if err != nil {
		return "", fmt.Errorf("multisig Transfer failed: %w", err)
	}

	txHex, ok := resp.MultisigTxset.(string)
	if !ok || txHex == "" {
		return "", fmt.Errorf("wallet did not return multisig_txset")
	}
	return txHex, nil
}

// VerifyMultisigOutputs inspects TxDataHex via DescribeTransfer before co-signing (fixes blind signing).
func (m *MoneroClient) VerifyMultisigOutputs(walletName, txDataHex string, expected map[string]uint64) error {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.DescribeTransfer(ctx, &walletrpc.DescribeTransferRequest{
		MultisigTxset: txDataHex,
	})
	if err != nil {
		return fmt.Errorf("DescribeTransfer failed: %w", err)
	}
	if len(resp.Desc) == 0 {
		return fmt.Errorf("DescribeTransfer returned empty description")
	}

	actual := make(map[string]uint64)
	for _, desc := range resp.Desc {
		for _, r := range desc.Recipients {
			actual[r.Address] += r.Amount
		}
		if desc.Address != "" && desc.Amount > 0 && len(desc.Recipients) == 0 {
			actual[desc.Address] += desc.Amount
		}
	}

	for addr, minAmt := range expected {
		if actual[addr] < minAmt {
			return fmt.Errorf("output verification failed for %s: expected >= %d, got %d", addr, minAmt, actual[addr])
		}
	}
	for addr := range actual {
		if _, allowed := expected[addr]; !allowed {
			return fmt.Errorf("unexpected output recipient %s in multisig transaction", addr)
		}
	}
	return nil
}

func (m *MoneroClient) SignMultisig(walletName, txDataHex string) (string, []string, error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.SignMultisig(ctx, &walletrpc.SignMultisigRequest{
		TxDataHex: txDataHex,
	})
	if err != nil {
		return "", nil, fmt.Errorf("SignMultisig failed: %w", err)
	}
	return resp.TxDataHex, resp.TxHashList, nil
}

func (m *MoneroClient) SubmitMultisig(walletName, signedTxDataHex string) ([]string, error) {
	if err := m.EnsureVaultWallet(walletName); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	resp, err := m.client.SubmitMultisig(ctx, &walletrpc.SubmitMultisigRequest{
		TxDataHex: signedTxDataHex,
	})
	if err != nil {
		return nil, fmt.Errorf("SubmitMultisig failed: %w", err)
	}
	return resp.TxHashList, nil
}

func (m *MoneroClient) GetBlockHeight() (uint64, error) {
	payload := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      "0",
		"method":  "get_info",
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, m.daemonRPCURL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	var result struct {
		Result struct {
			Height uint64 `json:"height"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return 0, err
	}
	return result.Result.Height, nil
}

// ============================================================================
// Oracle Pool & Heartbeat Subsystems
// ============================================================================

type HeartbeatSystem struct {
	dht      *KademliaDHT
	identity *PersistedIdentity
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func NewHeartbeatSystem(dht *KademliaDHT, id *PersistedIdentity) *HeartbeatSystem {
	return &HeartbeatSystem{
		dht:      dht,
		identity: id,
		stopCh:   make(chan struct{}),
	}
}

func (h *HeartbeatSystem) Start() {
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		ticker := time.NewTicker(HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-h.stopCh:
				return
			case <-ticker.C:
				if h.identity.IsOracle {
					h.PublishOraclePoolInfo(true)
				}
			}
		}
	}()
}

func (h *HeartbeatSystem) PublishOraclePoolInfo(online bool) {
	info := OraclePoolInfo{
		PubKey:        h.identity.PublicKeyHex,
		I2PAddress:    h.identity.I2PAddr,
		PayoutAddress: h.identity.PayoutAddress,
		StakeAmount:   h.identity.OracleStake,
		LastSeen:      time.Now().UTC(),
		Online:        online,
	}
	raw, _ := json.Marshal(info)
	if sig, err := signData(h.identity.PrivateKeyHex, raw); err == nil {
		info.Signature = sig
	}
	data, _ := json.Marshal(info)
	h.dht.StoreValue("oracle:"+h.identity.PublicKeyHex, data)
}

func (h *HeartbeatSystem) Stop() {
	if h.identity.IsOracle {
		h.PublishOraclePoolInfo(false)
	}
	close(h.stopCh)
	h.wg.Wait()
}

type OracleSystem struct {
	dht      *KademliaDHT
	identity *PersistedIdentity
}

func NewOracleSystem(dht *KademliaDHT, id *PersistedIdentity) *OracleSystem {
	return &OracleSystem{
		dht:      dht,
		identity: id,
	}
}

func (o *OracleSystem) AnnounceAsOracle(stakeAmount uint64) error {
	if stakeAmount < MinOracleStakePiconero {
		return fmt.Errorf("minimum oracle stake is %.2f XMR", float64(MinOracleStakePiconero)/1e12)
	}
	o.identity.IsOracle = true
	o.identity.OracleStake = stakeAmount

	ann := OraclePoolInfo{
		PubKey:        o.identity.PublicKeyHex,
		I2PAddress:    o.identity.I2PAddr,
		PayoutAddress: o.identity.PayoutAddress,
		StakeAmount:   stakeAmount,
		LastSeen:      time.Now().UTC(),
		Online:        true,
	}
	raw, _ := json.Marshal(ann)
	sig, err := signData(o.identity.PrivateKeyHex, raw)
	if err != nil {
		return err
	}
	ann.Signature = sig
	data, _ := json.Marshal(ann)
	o.dht.StoreValue("oracle:"+o.identity.PublicKeyHex, data)
	return nil
}

func (o *OracleSystem) GetActiveOracles() []OraclePoolInfo {
	entries := o.dht.GetValuesWithPrefix("oracle:")
	var active []OraclePoolInfo
	for _, val := range entries {
		var ann OraclePoolInfo
		if err := json.Unmarshal(val, &ann); err != nil {
			continue
		}
		if ann.Online && time.Since(ann.LastSeen) <= HeartbeatTTL && ann.StakeAmount >= MinOracleStakePiconero {
			active = append(active, ann)
		}
	}
	return active
}

func (o *OracleSystem) SelectOracles(marketID string) []OraclePoolInfo {
	active := o.GetActiveOracles()
	if len(active) <= MaxOraclesRequired {
		return active
	}
	sort.Slice(active, func(i, j int) bool {
		return sha256Hash([]byte(marketID+active[i].PubKey)) < sha256Hash([]byte(marketID+active[j].PubKey))
	})
	return active[:MaxOraclesRequired]
}

// ============================================================================
// Payout, Multisig Handshake & Refund Engine (All 8 Fixes + 6 Features)
// ============================================================================

type SettlementEngine struct {
	dht      *KademliaDHT
	monero   *MoneroClient
	identity *PersistedIdentity
	oracles  *OracleSystem
	nonces   *NonceTracker
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func NewSettlementEngine(dht *KademliaDHT, monero *MoneroClient, id *PersistedIdentity, oracles *OracleSystem) *SettlementEngine {
	return &SettlementEngine{
		dht:      dht,
		monero:   monero,
		identity: id,
		oracles:  oracles,
		nonces:   NewNonceTracker(),
		stopCh:   make(chan struct{}),
	}
}

func (s *SettlementEngine) RegisterHandlers() {
	s.dht.RegisterHandler("VAULT_INIT", s.handleVaultInit)
	s.dht.RegisterHandler("MULTISIG_FINALIZE", s.handleMultisigFinalize)
	s.dht.RegisterHandler("MULTISIG_SYNC", s.handleMultisigSync)
	s.dht.RegisterHandler("PAYOUT_HAPPY", s.handleHappyPathIncoming)
	s.dht.RegisterHandler("PAYOUT_FALLBACK", s.handleFallbackSignRequest)
	s.dht.RegisterHandler("REFUND_REQUEST", s.handleRefundRequest)
}

func (s *SettlementEngine) StartWatcher() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(WatcherInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				s.runBackgroundSync()
			}
		}
	}()
}

func (s *SettlementEngine) StopWatcher() {
	close(s.stopCh)
	s.wg.Wait()
}

func (s *SettlementEngine) runBackgroundSync() {
	if s.monero == nil {
		return
	}
	for _, v := range s.identity.Vaults {
		if v.Status == "locked" {
			if exported, err := s.monero.ExportMultisigInfo(v.WalletName); err == nil && exported != "" {
				s.dht.StoreValue("msig_sync:"+v.VaultID+":"+s.identity.PublicKeyHex, []byte(exported))
			}
		}
	}
}

// Oracle Pool creates a dedicated per-vault wallet and returns fresh PrepareMultisig info.
func (s *SettlementEngine) handleVaultInit(msg DHTMessage) DHTMessage {
	if !s.identity.IsOracle || s.monero == nil {
		return DHTMessage{Type: "VAULT_INIT_RESP", Error: "oracle pool or monero wallet unavailable"}
	}
	var req struct {
		VaultID           string `json:"vault_id"`
		MakerMultisigInfo string `json:"maker_multisig_info"`
		BettorMultisig    string `json:"bettor_multisig_info"`
	}
	if err := json.Unmarshal(msg.Payload, &req); err != nil || req.VaultID == "" {
		return DHTMessage{Type: "VAULT_INIT_RESP", Error: "invalid vault init request"}
	}
	walletName := "vault_" + req.VaultID
	oracleInfo, err := s.monero.PrepareMultisig(walletName)
	if err != nil {
		return DHTMessage{Type: "VAULT_INIT_RESP", Error: err.Error()}
	}
	addr, round2Info, err := s.monero.Make2of3Multisig(walletName, req.MakerMultisigInfo, req.BettorMultisig)
	if err != nil {
		return DHTMessage{Type: "VAULT_INIT_RESP", Error: err.Error()}
	}
	payload, _ := json.Marshal(map[string]string{
		"oracle_multisig_info": oracleInfo,
		"round2_oracle_info":   round2Info,
		"vault_address":        addr,
	})
	return DHTMessage{Type: "VAULT_INIT_RESP", Payload: payload}
}

// Automated Round-2 FinalizeMultisig handler for Maker & Oracle Pool.
func (s *SettlementEngine) handleMultisigFinalize(msg DHTMessage) DHTMessage {
	if s.monero == nil {
		return DHTMessage{Type: "MULTISIG_FINALIZE_RESP", Error: "monero wallet unavailable"}
	}
	var req struct {
		VaultID    string   `json:"vault_id"`
		Round2Info []string `json:"round2_info"`
	}
	if err := json.Unmarshal(msg.Payload, &req); err != nil || req.VaultID == "" {
		return DHTMessage{Type: "MULTISIG_FINALIZE_RESP", Error: "invalid finalize request"}
	}
	walletName := "vault_" + req.VaultID
	addr, err := s.monero.FinalizeMultisig(walletName, req.Round2Info)
	if err != nil {
		return DHTMessage{Type: "MULTISIG_FINALIZE_RESP", Error: err.Error()}
	}
	payload, _ := json.Marshal(map[string]string{"vault_address": addr})
	return DHTMessage{Type: "MULTISIG_FINALIZE_RESP", Payload: payload}
}

func (s *SettlementEngine) handleMultisigSync(msg DHTMessage) DHTMessage {
	var req struct {
		VaultID string `json:"vault_id"`
		Info    string `json:"info"`
	}
	if err := json.Unmarshal(msg.Payload, &req); err != nil || req.VaultID == "" {
		return DHTMessage{Type: "MULTISIG_SYNC_RESP", Error: "invalid sync request"}
	}
	walletName := "vault_" + req.VaultID
	if s.monero != nil && req.Info != "" {
		_, _ = s.monero.ImportMultisigInfo(walletName, []string{req.Info})
		if localInfo, err := s.monero.ExportMultisigInfo(walletName); err == nil {
			payload, _ := json.Marshal(map[string]string{"vault_id": req.VaultID, "info": localInfo})
			return DHTMessage{Type: "MULTISIG_SYNC_RESP", Payload: payload}
		}
	}
	return DHTMessage{Type: "MULTISIG_SYNC_RESP"}
}

// Phase 4 (Winner side): Verify proof, nonce, and DescribeTransfer outputs before co-signing 2-of-3.
func (s *SettlementEngine) handleHappyPathIncoming(msg DHTMessage) DHTMessage {
	var pkg PayoutPackage
	if err := json.Unmarshal(msg.Payload, &pkg); err != nil {
		return DHTMessage{Type: "PAYOUT_HAPPY_RESP", Error: "invalid payout package"}
	}
	if !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return DHTMessage{Type: "PAYOUT_HAPPY_RESP", Error: "stale or replayed nonce"}
	}
	if s.monero == nil {
		return DHTMessage{Type: "PAYOUT_HAPPY_RESP", Error: "monero wallet unavailable"}
	}
	if !s.verifyResolutionProof(pkg.Proof) {
		return DHTMessage{Type: "PAYOUT_HAPPY_RESP", Error: "invalid or unsigned oracle resolution proof"}
	}

	walletName := "vault_" + pkg.VaultID
	if pkg.ExportedInfo != "" {
		_, _ = s.monero.ImportMultisigInfo(walletName, []string{pkg.ExportedInfo})
	}

	expected := map[string]uint64{
		pkg.WinnerAddress: pkg.WinnerAmount,
		pkg.OracleAddress: pkg.OracleAmount,
	}
	if err := s.monero.VerifyMultisigOutputs(walletName, pkg.TxDataHex, expected); err != nil {
		return DHTMessage{Type: "PAYOUT_HAPPY_RESP", Error: err.Error()}
	}

	signedHex, _, err := s.monero.SignMultisig(walletName, pkg.TxDataHex)
	if err != nil {
		return DHTMessage{Type: "PAYOUT_HAPPY_RESP", Error: err.Error()}
	}
	txHashes, err := s.monero.SubmitMultisig(walletName, signedHex)
	if err != nil {
		return DHTMessage{Type: "PAYOUT_HAPPY_RESP", Error: err.Error()}
	}

	txHash := ""
	if len(txHashes) > 0 {
		txHash = txHashes[0]
	}
	fmt.Printf("\n[Phase 4 Happy Path] Verified outputs, co-signed 2-of-3 & broadcasted! TxHash: %s\n", txHash)
	respPayload, _ := json.Marshal(map[string]string{"tx_hash": txHash})
	return DHTMessage{Type: "PAYOUT_HAPPY_RESP", Payload: respPayload}
}

// Phase 5 (Oracle Pool side): Verify block-height 72h timeout, nonce, proof, and DescribeTransfer outputs.
func (s *SettlementEngine) handleFallbackSignRequest(msg DHTMessage) DHTMessage {
	if !s.identity.IsOracle || s.monero == nil {
		return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Error: "oracle pool or monero wallet unavailable"}
	}
	var pkg PayoutPackage
	if err := json.Unmarshal(msg.Payload, &pkg); err != nil {
		return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Error: "invalid fallback package"}
	}
	if !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Error: "stale or replayed nonce"}
	}
	if !s.verifyResolutionProof(pkg.Proof) {
		return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Error: "invalid or unsigned oracle resolution proof"}
	}

	currentHeight, err := s.monero.GetBlockHeight()
	if err != nil {
		return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Error: fmt.Sprintf("failed to query block height: %v", err)}
	}
	unlockHeight := pkg.Proof.ResolvedBlockHeight + FallbackTimeoutBlocks
	if currentHeight < unlockHeight {
		return DHTMessage{
			Type:  "PAYOUT_FALLBACK_RESP",
			Error: fmt.Sprintf("fallback timeout not reached (%d blocks remaining)", unlockHeight-currentHeight),
		}
	}

	totalPool := pkg.WinnerAmount + pkg.OracleAmount
	_, expectedOracleFee := ComputePayoutSplit(totalPool)
	if pkg.OracleAmount < expectedOracleFee {
		return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Error: "oracle fee output below required 1%"}
	}

	walletName := "vault_" + pkg.VaultID
	if pkg.ExportedInfo != "" {
		_, _ = s.monero.ImportMultisigInfo(walletName, []string{pkg.ExportedInfo})
	}

	expected := map[string]uint64{
		pkg.WinnerAddress: pkg.WinnerAmount,
		pkg.OracleAddress: pkg.OracleAmount,
	}
	if err := s.monero.VerifyMultisigOutputs(walletName, pkg.TxDataHex, expected); err != nil {
		return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Error: err.Error()}
	}

	signedHex, _, err := s.monero.SignMultisig(walletName, pkg.TxDataHex)
	if err != nil {
		return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Error: err.Error()}
	}

	respPkg := PayoutPackage{
		MarketID:    pkg.MarketID,
		VaultID:     pkg.VaultID,
		SignedTxHex: signedHex,
		SignerRole:  "oracle_pool",
	}
	payload, _ := json.Marshal(respPkg)
	return DHTMessage{Type: "PAYOUT_FALLBACK_RESP", Payload: payload}
}

// Refund Handler: Co-signs 2-of-3 refund if FundingDeadline passed and only one side funded.
func (s *SettlementEngine) handleRefundRequest(msg DHTMessage) DHTMessage {
	if !s.identity.IsOracle || s.monero == nil {
		return DHTMessage{Type: "REFUND_RESP", Error: "oracle pool or monero wallet unavailable"}
	}
	var pkg PayoutPackage
	if err := json.Unmarshal(msg.Payload, &pkg); err != nil {
		return DHTMessage{Type: "REFUND_RESP", Error: "invalid refund request"}
	}
	if !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return DHTMessage{Type: "REFUND_RESP", Error: "stale or replayed nonce"}
	}

	vRaw, ok := s.dht.GetValue("vault:" + pkg.VaultID)
	if !ok {
		return DHTMessage{Type: "REFUND_RESP", Error: "vault record not found"}
	}
	var vault MultisigVault
	_ = json.Unmarshal(vRaw, &vault)

	if time.Now().UTC().Before(vault.FundingDeadline) {
		return DHTMessage{Type: "REFUND_RESP", Error: "funding deadline has not expired yet"}
	}
	if vault.BettorFunded && vault.MakerFunded {
		return DHTMessage{Type: "REFUND_RESP", Error: "vault is fully funded; refund not permitted"}
	}

	walletName := "vault_" + pkg.VaultID
	if pkg.ExportedInfo != "" {
		_, _ = s.monero.ImportMultisigInfo(walletName, []string{pkg.ExportedInfo})
	}

	expected := map[string]uint64{pkg.WinnerAddress: pkg.WinnerAmount}
	if err := s.monero.VerifyMultisigOutputs(walletName, pkg.TxDataHex, expected); err != nil {
		return DHTMessage{Type: "REFUND_RESP", Error: err.Error()}
	}

	signedHex, _, err := s.monero.SignMultisig(walletName, pkg.TxDataHex)
	if err != nil {
		return DHTMessage{Type: "REFUND_RESP", Error: err.Error()}
	}
	respPkg := PayoutPackage{VaultID: pkg.VaultID, SignedTxHex: signedHex, SignerRole: "oracle_refund"}
	payload, _ := json.Marshal(respPkg)
	return DHTMessage{Type: "REFUND_RESP", Payload: payload}
}

// Verifies Ed25519 signature on every OracleVote and checks majority.
func (s *SettlementEngine) verifyResolutionProof(proof ResolutionProof) bool {
	if proof.FinalOutcome != "Yes" && proof.FinalOutcome != "No" || len(proof.Votes) == 0 {
		return false
	}
	yesCount, noCount := 0, 0
	seenOracles := make(map[string]bool)
	for _, v := range proof.Votes {
		if seenOracles[v.OraclePub] {
			continue
		}
		if !verifySignature(v.OraclePub, v.CanonicalBytes(), v.Signature) {
			continue
		}
		seenOracles[v.OraclePub] = true
		if v.Outcome == "Yes" {
			yesCount++
		} else if v.Outcome == "No" {
			noCount++
		}
	}
	if yesCount == 0 && noCount == 0 {
		return false
	}
	if proof.FinalOutcome == "Yes" && yesCount <= noCount {
		return false
	}
	if proof.FinalOutcome == "No" && noCount <= yesCount {
		return false
	}
	return true
}

func ComputePayoutSplit(totalPool uint64) (winnerAmount uint64, oracleFee uint64) {
	oracleFee = totalPool * OracleFeePercent / 100
	winnerAmount = totalPool - oracleFee
	return winnerAmount, oracleFee
}

// ============================================================================
// Interactive CLI Client
// ============================================================================

type PredictionClient struct {
	dataDir    string
	identity   *PersistedIdentity
	helper     *CryptoHelper
	network    *I2PNetwork
	dht        *KademliaDHT
	monero     *MoneroClient
	heartbeat  *HeartbeatSystem
	oracles    *OracleSystem
	settlement *SettlementEngine
	session    *SessionData
	reader     *bufio.Reader
}

func NewPredictionClient(dataDir string, id *PersistedIdentity, helper *CryptoHelper, net *I2PNetwork, monero *MoneroClient, reader *bufio.Reader) *PredictionClient {
	session := NewSessionData()
	dht := NewKademliaDHT(id.I2PAddr, session, net)
	for _, peer := range id.KnownPeers {
		_ = dht.AddPeer(peer)
	}
	oracles := NewOracleSystem(dht, id)
	heartbeat := NewHeartbeatSystem(dht, id)
	settlement := NewSettlementEngine(dht, monero, id, oracles)
	settlement.RegisterHandlers()

	return &PredictionClient{
		dataDir:    dataDir,
		identity:   id,
		helper:     helper,
		network:    net,
		dht:        dht,
		monero:     monero,
		heartbeat:  heartbeat,
		oracles:    oracles,
		settlement: settlement,
		session:    session,
		reader:     reader,
	}
}

func (c *PredictionClient) readLine(prompt string) string {
	fmt.Print(prompt)
	text, _ := c.reader.ReadString('\n')
	return strings.TrimSpace(text)
}

func (c *PredictionClient) printBanner() {
	fmt.Println("===============================================================")
	fmt.Println("  InternetZero - Per-Vault 2-of-3 Monero Multisig Market")
	fmt.Println("  Network: I2P | Escrow: Isolated 2-of-3 Multisig Wallets")
	fmt.Printf("  Oracle Fee: %d%% | Fallback: %d blocks (~72h)\n",
		OracleFeePercent, FallbackTimeoutBlocks)
	fmt.Println("===============================================================")
}

func (c *PredictionClient) Run() {
	c.printBanner()

	if c.network != nil {
		if err := c.network.StartListener(c.dht.HandleConnection); err != nil {
			fmt.Printf("Warning: I2P listener failed: %v\n", err)
		}
	}
	c.dht.Start()
	c.heartbeat.Start()
	c.settlement.StartWatcher()

	defer func() {
		c.settlement.StopWatcher()
		c.heartbeat.Stop()
		c.dht.Stop()
		if c.network != nil {
			c.network.Stop()
		}
		_ = SaveIdentity(c.dataDir, c.identity, c.helper)
	}()

	for {
		fmt.Println("\n--- Main Menu ---")
		fmt.Println("1.  [Phase 1] Post New Market (Verify Live Oracle Pool)")
		fmt.Println("2.  [Phase 1] Browse Open Markets")
		fmt.Println("3.  [Phase 1] Join Market & Create Isolated 2-of-3 Vault")
		fmt.Println("4.  [Phase 2] Submit / Verify Deposit Proof (CheckTxKey)")
		fmt.Println("5.  [Phase 3] Vote / Publish Signed ResolutionProof")
		fmt.Println("6.  [Phase 4] Settle Payout (Happy Path: Loser -> Winner)")
		fmt.Println("7.  [Phase 5] Claim Fallback Payout (2160-Block Timeout)")
		fmt.Println("8.  [Refund]  Claim Partial-Funding Refund (24h Timeout)")
		fmt.Println("9.  My Markets & Vaults")
		fmt.Println("10. Announce as Oracle Pool")
		fmt.Println("11. Show Identity, I2P Address & Wallet Status")
		fmt.Println("12. Check Monero Balance")
		fmt.Println("13. Add Peer & Network Status")
		fmt.Println("0.  Exit")

		choice := c.readLine("Select option: ")
		switch choice {
		case "1":
			c.postMarket()
		case "2":
			c.browseMarkets()
		case "3":
			c.joinMarketAndCreateVault()
		case "4":
			c.verifyFundingWithTxKey()
		case "5":
			c.voteAndResolve()
		case "6":
			c.settleHappyPath()
		case "7":
			c.claimFallbackPath()
		case "8":
			c.claimPartialFundingRefund()
		case "9":
			c.showMyMarketsAndVaults()
		case "10":
			c.announceOracle()
		case "11":
			c.showIdentity()
		case "12":
			c.checkBalance()
		case "13":
			c.managePeersAndStatus()
		case "0":
			fmt.Println("Saving identity and shutting down...")
			return
		default:
			fmt.Println("Invalid option.")
		}
	}
}

func (c *PredictionClient) postMarket() {
	question := c.readLine("Market question: ")
	if question == "" {
		fmt.Println("Question cannot be empty.")
		return
	}
	desc := c.readLine("Resolution criteria: ")
	makerSide := c.readLine("Maker's side (Yes/No): ")
	if makerSide != "Yes" && makerSide != "No" {
		fmt.Println("Maker side must be 'Yes' or 'No'.")
		return
	}
	heightStr := c.readLine("Resolution Monero block height: ")
	height, err := strconv.ParseUint(heightStr, 10, 64)
	if err != nil || height == 0 {
		fmt.Println("Invalid block height.")
		return
	}
	wagerStr := c.readLine("Bettor wager in XMR: ")
	wagerXMR, err := strconv.ParseFloat(wagerStr, 64)
	if err != nil || uint64(wagerXMR*1e12) < MinBetSizePiconero {
		fmt.Printf("Minimum bet is %.4f XMR.\n", float64(MinBetSizePiconero)/1e12)
		return
	}
	counterStr := c.readLine("Maker counter-bet in XMR: ")
	counterXMR, err := strconv.ParseFloat(counterStr, 64)
	if err != nil || uint64(counterXMR*1e12) < MinBetSizePiconero {
		fmt.Printf("Minimum counter-bet is %.4f XMR.\n", float64(MinBetSizePiconero)/1e12)
		return
	}

	oracles := c.oracles.GetActiveOracles()
	var selectedOracle OraclePoolInfo
	if len(oracles) > 0 {
		selectedOracle = oracles[0]
		if err := c.dht.PingPeer(selectedOracle.I2PAddress); err == nil {
			fmt.Printf("Verified live Oracle Pool: %s\n", selectedOracle.I2PAddress)
		}
	} else {
		selectedOracle.I2PAddress = c.readLine("Oracle Pool I2P address: ")
		selectedOracle.PayoutAddress = c.readLine("Oracle Pool XMR payout address: ")
	}

	market := Market{
		ID:                    sha256Hash([]byte(question + c.identity.PublicKeyHex + time.Now().UTC().String()))[:16],
		CreatorPubKey:         c.identity.PublicKeyHex,
		CreatorI2P:            c.identity.I2PAddr,
		CreatorPayoutAddr:     c.identity.PayoutAddress,
		MakerSide:             makerSide,
		Question:              question,
		Description:           desc,
		ResolutionBlockHeight: height,
		BettorWagerPiconero:   uint64(wagerXMR * 1e12),
		MakerCounterPiconero:  uint64(counterXMR * 1e12),
		OraclePoolI2P:         selectedOracle.I2PAddress,
		OraclePoolPubKey:      selectedOracle.PubKey,
		OraclePoolPayoutAddr:  selectedOracle.PayoutAddress,
		CreatedAt:             time.Now().UTC(),
		Status:                "open",
	}

	raw, _ := json.Marshal(market)
	sig, err := signData(c.identity.PrivateKeyHex, raw)
	if err != nil {
		fmt.Printf("Failed to sign market: %v\n", err)
		return
	}
	market.Signature = sig

	data, _ := json.Marshal(market)
	c.dht.StoreValue("market:"+market.ID, data)
	c.identity.ActiveMarkets = append(c.identity.ActiveMarkets, market)
	_ = SaveIdentity(c.dataDir, c.identity, c.helper)

	fmt.Printf("Market [%s] published!\n", market.ID)
}

func (c *PredictionClient) browseMarkets() {
	entries := c.dht.GetValuesWithPrefix("market:")
	if len(entries) == 0 {
		fmt.Println("No markets found in DHT.")
		return
	}
	for _, val := range entries {
		var m Market
		if err := json.Unmarshal(val, &m); err != nil {
			continue
		}
		fmt.Printf("[%s] %s | Maker: %s (%.4f vs %.4f XMR) | Block: %d | Status: %s\n",
			m.ID, m.Question, m.MakerSide,
			float64(m.BettorWagerPiconero)/1e12, float64(m.MakerCounterPiconero)/1e12,
			m.ResolutionBlockHeight, m.Status)
	}
}

// Phase 1: Creates isolated per-vault wallets, requests fresh Oracle Key C, and runs Round-2 FinalizeMultisig.
func (c *PredictionClient) joinMarketAndCreateVault() {
	if c.monero == nil {
		fmt.Println("Monero wallet RPC is required.")
		return
	}
	marketID := c.readLine("Market ID to join: ")
	raw, ok := c.dht.GetValue("market:" + marketID)
	if !ok {
		fmt.Println("Market not found.")
		return
	}
	var market Market
	if err := json.Unmarshal(raw, &market); err != nil {
		fmt.Println("Corrupt market data.")
		return
	}

	vaultID := sha256Hash([]byte(market.ID + c.identity.PublicKeyHex + time.Now().UTC().String()))[:16]
	walletName := "vault_" + vaultID

	bettorInfo, err := c.monero.PrepareMultisig(walletName)
	if err != nil {
		fmt.Printf("Failed to prepare Bettor multisig info: %v\n", err)
		return
	}

	makerInfo := c.readLine("Enter Maker's MultisigInfo for this vault (or leave blank if local test): ")
	initPayload, _ := json.Marshal(map[string]string{
		"vault_id":             vaultID,
		"maker_multisig_info":  makerInfo,
		"bettor_multisig_info": bettorInfo,
	})
	resp, err := c.dht.SendDirect(market.OraclePoolI2P, DHTMessage{
		Type:    "VAULT_INIT",
		Payload: initPayload,
	})
	if err != nil || resp.Error != "" {
		fmt.Printf("Oracle Pool VAULT_INIT failed: %v %s\n", err, resp.Error)
		return
	}

	var initResp struct {
		OracleMultisigInfo string `json:"oracle_multisig_info"`
		Round2OracleInfo   string `json:"round2_oracle_info"`
		VaultAddress       string `json:"vault_address"`
	}
	_ = json.Unmarshal(resp.Payload, &initResp)

	vaultAddr, round2Bettor, err := c.monero.Make2of3Multisig(walletName, makerInfo, initResp.OracleMultisigInfo)
	if err != nil {
		fmt.Printf("Make2of3Multisig failed: %v\n", err)
		return
	}

	if round2Bettor != "" && initResp.Round2OracleInfo != "" {
		finalAddr, err := c.monero.FinalizeMultisig(walletName, []string{initResp.Round2OracleInfo})
		if err == nil && finalAddr != "" {
			vaultAddr = finalAddr
		}
		finPayload, _ := json.Marshal(map[string]interface{}{
			"vault_id":    vaultID,
			"round2_info": []string{round2Bettor},
		})
		_, _ = c.dht.SendDirect(market.OraclePoolI2P, DHTMessage{
			Type:    "MULTISIG_FINALIZE",
			Payload: finPayload,
		})
	}

	bettorSide := "No"
	if market.MakerSide == "No" {
		bettorSide = "Yes"
	}

	vault := MultisigVault{
		VaultID:              vaultID,
		MarketID:             market.ID,
		WalletName:           walletName,
		BettorPubKey:         c.identity.PublicKeyHex,
		BettorI2P:            c.identity.I2PAddr,
		BettorPayoutAddr:     c.identity.PayoutAddress,
		BettorSide:           bettorSide,
		BettorMultisigInfo:   bettorInfo,
		MakerMultisigInfo:    makerInfo,
		OracleMultisigInfo:   initResp.OracleMultisigInfo,
		Round2BettorInfo:     round2Bettor,
		Round2OracleInfo:     initResp.Round2OracleInfo,
		SharedVaultAddress:   vaultAddr,
		BettorWagerPiconero:  market.BettorWagerPiconero,
		MakerCounterPiconero: market.MakerCounterPiconero,
		FundingDeadline:      time.Now().UTC().Add(time.Duration(FundingTimeoutHours) * time.Hour),
		Status:               "funding",
		CreatedAt:            time.Now().UTC(),
	}

	vData, _ := json.Marshal(vault)
	c.dht.StoreValue("vault:"+vault.VaultID, vData)
	c.identity.Vaults = append(c.identity.Vaults, vault)
	_ = SaveIdentity(c.dataDir, c.identity, c.helper)

	fmt.Printf("Isolated 2-of-3 Vault [%s] created! Address: %s\n", vault.VaultID, vault.SharedVaultAddress)
}

// Phase 2: Verifies per-party deposits using CheckTxKey so attribution is unambiguous.
func (c *PredictionClient) verifyFundingWithTxKey() {
	if c.monero == nil {
		fmt.Println("Monero wallet RPC is not connected.")
		return
	}
	vaultID := c.readLine("Vault ID: ")
	vault, idx := c.findLocalVault(vaultID)
	if vault == nil {
		fmt.Println("Vault not found locally.")
		return
	}

	role := c.readLine("Verify role (bettor/maker): ")
	txid := c.readLine("Deposit TxID: ")
	txKey := c.readLine("Deposit TxKey: ")

	expected := vault.BettorWagerPiconero
	if role == "maker" {
		expected = vault.MakerCounterPiconero
	}

	ok, received, err := c.monero.VerifyPartyDeposit(txid, txKey, vault.SharedVaultAddress, expected)
	if err != nil {
		fmt.Printf("CheckTxKey error: %v\n", err)
		return
	}
	fmt.Printf("Verified %s deposit: %.4f XMR (Confirmed & Sufficient: %v)\n", role, float64(received)/1e12, ok)

	if ok {
		if role == "bettor" {
			vault.BettorFunded = true
			vault.BettorTxID = txid
			vault.BettorTxKey = txKey
		} else {
			vault.MakerFunded = true
			vault.MakerTxID = txid
			vault.MakerTxKey = txKey
		}
		if vault.BettorFunded && vault.MakerFunded {
			vault.Status = "locked"
		}
		c.identity.Vaults[idx] = *vault
		vData, _ := json.Marshal(vault)
		c.dht.StoreValue("vault:"+vault.VaultID, vData)
		_ = SaveIdentity(c.dataDir, c.identity, c.helper)
	}
}

func (c *PredictionClient) voteAndResolve() {
	marketID := c.readLine("Market ID: ")
	outcome := c.readLine("Outcome (Yes/No): ")
	if outcome != "Yes" && outcome != "No" {
		fmt.Println("Outcome must be 'Yes' or 'No'.")
		return
	}

	vote := OracleVote{
		MarketID:  marketID,
		OraclePub: c.identity.PublicKeyHex,
		OracleI2P: c.identity.I2PAddr,
		Outcome:   outcome,
		VotedAt:   time.Now().UTC(),
	}
	sig, err := signData(c.identity.PrivateKeyHex, vote.CanonicalBytes())
	if err != nil {
		fmt.Printf("Failed to sign vote: %v\n", err)
		return
	}
	vote.Signature = sig

	vData, _ := json.Marshal(vote)
	c.dht.StoreValue("vote:"+marketID+":"+c.identity.PublicKeyHex, vData)

	entries := c.dht.GetValuesWithPrefix("vote:" + marketID + ":")
	var votes []OracleVote
	yesCount, noCount := 0, 0
	for _, val := range entries {
		var v OracleVote
		if err := json.Unmarshal(val, &v); err == nil && verifySignature(v.OraclePub, v.CanonicalBytes(), v.Signature) {
			votes = append(votes, v)
			if v.Outcome == "Yes" {
				yesCount++
			} else if v.Outcome == "No" {
				noCount++
			}
		}
	}

	if yesCount != noCount {
		finalOutcome := "Yes"
		if noCount > yesCount {
			finalOutcome = "No"
		}
		var blockHeight uint64
		if c.monero != nil {
			blockHeight, _ = c.monero.GetBlockHeight()
		}
		proof := ResolutionProof{
			MarketID:            marketID,
			FinalOutcome:        finalOutcome,
			ResolvedBlockHeight: blockHeight,
			ResolvedAt:          time.Now().UTC(),
			Votes:               votes,
			OraclePubKey:        c.identity.PublicKeyHex,
		}
		pRaw, _ := json.Marshal(proof)
		if sig, err := signData(c.identity.PrivateKeyHex, pRaw); err == nil {
			proof.Signature = sig
		}
		pData, _ := json.Marshal(proof)
		c.dht.StoreValue("resolution:"+marketID, pData)
		fmt.Printf("ResolutionProof published at block %d: %s (%d Yes / %d No).\n",
			blockHeight, finalOutcome, yesCount, noCount)
	}
}

func (c *PredictionClient) settleHappyPath() {
	if c.monero == nil {
		fmt.Println("Monero wallet RPC is required.")
		return
	}
	vaultID := c.readLine("Vault ID: ")
	vault, idx := c.findLocalVault(vaultID)
	if vault == nil {
		fmt.Println("Vault not found.")
		return
	}
	mRaw, ok := c.dht.GetValue("market:" + vault.MarketID)
	if !ok {
		fmt.Println("Market record not found.")
		return
	}
	var market Market
	_ = json.Unmarshal(mRaw, &market)

	rRaw, ok := c.dht.GetValue("resolution:" + vault.MarketID)
	if !ok {
		fmt.Println("Market has no ResolutionProof on DHT yet.")
		return
	}
	var proof ResolutionProof
	_ = json.Unmarshal(rRaw, &proof)

	winnerAddr, winnerI2P := vault.BettorPayoutAddr, vault.BettorI2P
	if proof.FinalOutcome == market.MakerSide {
		winnerAddr, winnerI2P = market.CreatorPayoutAddr, market.CreatorI2P
	}

	totalPool := vault.BettorWagerPiconero + vault.MakerCounterPiconero
	winnerAmt, oracleFee := ComputePayoutSplit(totalPool)

	dests := []walletrpc.Destination{
		{Address: winnerAddr, Amount: winnerAmt},
		{Address: market.OraclePoolPayoutAddr, Amount: oracleFee},
	}
	txHex, err := c.monero.CreateMultisigPayoutTx(vault.WalletName, dests)
	if err != nil {
		fmt.Printf("Failed to build 1-of-3 payout tx: %v\n", err)
		return
	}
	exportedInfo, _ := c.monero.ExportMultisigInfo(vault.WalletName)

	pkg := PayoutPackage{
		MarketID:      vault.MarketID,
		VaultID:       vault.VaultID,
		Nonce:         randomNonce(),
		Timestamp:     time.Now().UTC(),
		TxDataHex:     txHex,
		ExportedInfo:  exportedInfo,
		WinnerAddress: winnerAddr,
		WinnerAmount:  winnerAmt,
		OracleAddress: market.OraclePoolPayoutAddr,
		OracleAmount:  oracleFee,
		Proof:         proof,
		SignerRole:    "loser",
		SenderPubKey:  c.identity.PublicKeyHex,
	}
	payload, _ := json.Marshal(pkg)

	resp, err := c.dht.SendDirect(winnerI2P, DHTMessage{
		Type:    "PAYOUT_HAPPY",
		Payload: payload,
	})
	if err != nil || resp.Error != "" {
		fmt.Printf("Happy path failed: %v %s\n", err, resp.Error)
		return
	}

	vault.Status = "settled"
	c.identity.Vaults[idx] = *vault
	_ = SaveIdentity(c.dataDir, c.identity, c.helper)
	fmt.Println("Happy Path settlement complete!")
}

func (c *PredictionClient) claimFallbackPath() {
	if c.monero == nil {
		fmt.Println("Monero wallet RPC is required.")
		return
	}
	vaultID := c.readLine("Vault ID: ")
	vault, idx := c.findLocalVault(vaultID)
	if vault == nil {
		fmt.Println("Vault not found.")
		return
	}
	mRaw, ok := c.dht.GetValue("market:" + vault.MarketID)
	if !ok {
		fmt.Println("Market record not found.")
		return
	}
	var market Market
	_ = json.Unmarshal(mRaw, &market)

	rRaw, ok := c.dht.GetValue("resolution:" + vault.MarketID)
	if !ok {
		fmt.Println("Market has no ResolutionProof on DHT yet.")
		return
	}
	var proof ResolutionProof
	_ = json.Unmarshal(rRaw, &proof)

	winnerAddr := vault.BettorPayoutAddr
	if proof.FinalOutcome == market.MakerSide {
		winnerAddr = market.CreatorPayoutAddr
	}
	totalPool := vault.BettorWagerPiconero + vault.MakerCounterPiconero
	winnerAmt, oracleFee := ComputePayoutSplit(totalPool)

	dests := []walletrpc.Destination{
		{Address: winnerAddr, Amount: winnerAmt},
		{Address: market.OraclePoolPayoutAddr, Amount: oracleFee},
	}
	txHex, err := c.monero.CreateMultisigPayoutTx(vault.WalletName, dests)
	if err != nil {
		fmt.Printf("Failed to build 1-of-3 fallback tx: %v\n", err)
		return
	}
	exportedInfo, _ := c.monero.ExportMultisigInfo(vault.WalletName)

	pkg := PayoutPackage{
		MarketID:      vault.MarketID,
		VaultID:       vault.VaultID,
		Nonce:         randomNonce(),
		Timestamp:     time.Now().UTC(),
		TxDataHex:     txHex,
		ExportedInfo:  exportedInfo,
		WinnerAddress: winnerAddr,
		WinnerAmount:  winnerAmt,
		OracleAddress: market.OraclePoolPayoutAddr,
		OracleAmount:  oracleFee,
		Proof:         proof,
		SignerRole:    "winner_fallback",
		SenderPubKey:  c.identity.PublicKeyHex,
	}
	payload, _ := json.Marshal(pkg)

	resp, err := c.dht.SendDirect(market.OraclePoolI2P, DHTMessage{
		Type:    "PAYOUT_FALLBACK",
		Payload: payload,
	})
	if err != nil || resp.Error != "" {
		fmt.Printf("Oracle Pool declined fallback: %v %s\n", err, resp.Error)
		return
	}

	var respPkg PayoutPackage
	if err := json.Unmarshal(resp.Payload, &respPkg); err != nil || respPkg.SignedTxHex == "" {
		fmt.Println("Invalid signed tx from Oracle Pool.")
		return
	}

	txHashes, err := c.monero.SubmitMultisig(vault.WalletName, respPkg.SignedTxHex)
	if err != nil {
		fmt.Printf("SubmitMultisig failed: %v\n", err)
		return
	}

	txHash := ""
	if len(txHashes) > 0 {
		txHash = txHashes[0]
	}
	vault.Status = "settled"
	vault.SettlementTxHash = txHash
	c.identity.Vaults[idx] = *vault
	_ = SaveIdentity(c.dataDir, c.identity, c.helper)
	fmt.Printf("Fallback settlement broadcasted! TxHash: %s\n", txHash)
}

func (c *PredictionClient) claimPartialFundingRefund() {
	if c.monero == nil {
		fmt.Println("Monero wallet RPC is required.")
		return
	}
	vaultID := c.readLine("Vault ID to refund: ")
	vault, idx := c.findLocalVault(vaultID)
	if vault == nil {
		fmt.Println("Vault not found.")
		return
	}
	mRaw, ok := c.dht.GetValue("market:" + vault.MarketID)
	if !ok {
		fmt.Println("Market record not found.")
		return
	}
	var market Market
	_ = json.Unmarshal(mRaw, &market)

	refundAmt := vault.BettorWagerPiconero
	if c.identity.PublicKeyHex == market.CreatorPubKey {
		refundAmt = vault.MakerCounterPiconero
	}

	dests := []walletrpc.Destination{
		{Address: c.identity.PayoutAddress, Amount: refundAmt},
	}
	txHex, err := c.monero.CreateMultisigPayoutTx(vault.WalletName, dests)
	if err != nil {
		fmt.Printf("Failed to build refund tx: %v\n", err)
		return
	}
	exportedInfo, _ := c.monero.ExportMultisigInfo(vault.WalletName)

	pkg := PayoutPackage{
		MarketID:      vault.MarketID,
		VaultID:       vault.VaultID,
		Nonce:         randomNonce(),
		Timestamp:     time.Now().UTC(),
		TxDataHex:     txHex,
		ExportedInfo:  exportedInfo,
		WinnerAddress: c.identity.PayoutAddress,
		WinnerAmount:  refundAmt,
		SignerRole:    "refund",
		SenderPubKey:  c.identity.PublicKeyHex,
	}
	payload, _ := json.Marshal(pkg)

	resp, err := c.dht.SendDirect(market.OraclePoolI2P, DHTMessage{
		Type:    "REFUND_REQUEST",
		Payload: payload,
	})
	if err != nil || resp.Error != "" {
		fmt.Printf("Refund declined: %v %s\n", err, resp.Error)
		return
	}

	var respPkg PayoutPackage
	_ = json.Unmarshal(resp.Payload, &respPkg)
	txHashes, err := c.monero.SubmitMultisig(vault.WalletName, respPkg.SignedTxHex)
	if err != nil {
		fmt.Printf("SubmitMultisig failed: %v\n", err)
		return
	}
	vault.Status = "refunded"
	if len(txHashes) > 0 {
		vault.SettlementTxHash = txHashes[0]
	}
	c.identity.Vaults[idx] = *vault
	_ = SaveIdentity(c.dataDir, c.identity, c.helper)
	fmt.Printf("Partial-funding refund broadcasted! TxHash: %s\n", vault.SettlementTxHash)
}

func (c *PredictionClient) findLocalVault(vaultID string) (*MultisigVault, int) {
	for i := range c.identity.Vaults {
		if c.identity.Vaults[i].VaultID == vaultID {
			return &c.identity.Vaults[i], i
		}
	}
	return nil, -1
}

func (c *PredictionClient) showMyMarketsAndVaults() {
	fmt.Printf("Active Markets (%d):\n", len(c.identity.ActiveMarkets))
	for _, m := range c.identity.ActiveMarkets {
		fmt.Printf("  - [%s] %s (%s)\n", m.ID, m.Question, m.Status)
	}
	fmt.Printf("Isolated 2-of-3 Vaults (%d):\n", len(c.identity.Vaults))
	for _, v := range c.identity.Vaults {
		fmt.Printf("  - [%s] Wallet: %s | Addr: %s | Status: %s\n",
			v.VaultID, v.WalletName, v.SharedVaultAddress, v.Status)
	}
}

func (c *PredictionClient) announceOracle() {
	stakeStr := c.readLine("Oracle stake in XMR (minimum 10.0): ")
	stakeXMR, err := strconv.ParseFloat(stakeStr, 64)
	if err != nil {
		fmt.Println("Invalid stake amount.")
		return
	}
	if err := c.oracles.AnnounceAsOracle(uint64(stakeXMR * 1e12)); err != nil {
		fmt.Printf("Failed to announce as oracle pool: %v\n", err)
		return
	}
	_ = SaveIdentity(c.dataDir, c.identity, c.helper)
	fmt.Println("Announced as Oracle Pool on DHT.")
}

func (c *PredictionClient) showIdentity() {
	fmt.Printf("Public Key:     %s\n", c.identity.PublicKeyHex)
	fmt.Printf("I2P Address:    %s\n", c.identity.I2PAddr)
	fmt.Printf("Payout Address: %s\n", c.identity.PayoutAddress)
	fmt.Printf("Is Oracle Pool: %v\n", c.identity.IsOracle)
}

func (c *PredictionClient) checkBalance() {
	if c.monero == nil {
		fmt.Println("Monero RPC is not connected.")
		return
	}
	total, unlocked, err := c.monero.GetBalance()
	if err != nil {
		fmt.Printf("Error fetching balance: %v\n", err)
		return
	}
	fmt.Printf("Total Balance:    %.6f XMR\n", float64(total)/1e12)
	fmt.Printf("Unlocked Balance: %.6f XMR\n", float64(unlocked)/1e12)
}

func (c *PredictionClient) managePeersAndStatus() {
	fmt.Printf("Known DHT Peers: %d | Active Oracle Pools: %d\n",
		c.dht.GetPeerCount(), len(c.oracles.GetActiveOracles()))
	if c.monero != nil {
		if h, err := c.monero.GetBlockHeight(); err == nil {
			fmt.Printf("Monero Height:   %d\n", h)
		}
	}
	addr := c.readLine("Add peer I2P address (or press Enter to skip): ")
	if addr != "" {
		if err := c.dht.AddPeer(addr); err != nil {
			fmt.Printf("Failed to add peer: %v\n", err)
			return
		}
		c.identity.KnownPeers = append(c.identity.KnownPeers, addr)
		_ = SaveIdentity(c.dataDir, c.identity, c.helper)
		fmt.Println("Peer added.")
	}
}

func main() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Print("Data directory [./pm_data]: ")
	dataDir, _ := reader.ReadString('\n')
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		dataDir = "./pm_data"
	}

	fmt.Print("Identity password: ")
	password, _ := reader.ReadString('\n')
	password = strings.TrimSpace(password)

	id, helper, err := LoadIdentity(dataDir, password)
	if err != nil {
		fmt.Printf("No existing identity loaded (%v). Creating a new one...\n", err)
		id, helper, err = CreateNewIdentity(password)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to create identity: %v\n", err)
			os.Exit(1)
		}
	}

	samAddr := os.Getenv("I2P_SAM_ADDR")
	if samAddr == "" {
		samAddr = DefaultSAMAddress
	}
	i2pNet, err := NewI2PNetwork(samAddr, "internetzero-pm", id.I2PKeysBoth)
	if err != nil {
		fmt.Printf("Warning: I2P unavailable (%v). Running in offline/local mode.\n", err)
	} else {
		id.I2PAddr = i2pNet.GetBase32Address()
		id.I2PKeysBoth = i2pNet.ExportKeys()
	}

	walletRPC := os.Getenv("XMR_WALLET_RPC")
	daemonRPC := os.Getenv("XMR_DAEMON_RPC")
	rpcUser := os.Getenv("XMR_RPC_USER")
	rpcPass := os.Getenv("XMR_RPC_PASS")
	walletPass := os.Getenv("XMR_WALLET_PASS")

	moneroClient, err := NewMoneroClient(walletRPC, daemonRPC, rpcUser, rpcPass, walletPass)
	if err != nil {
		fmt.Printf("Warning: Monero Wallet RPC unavailable (%v).\n", err)
	} else if id.PayoutAddress == "" {
		if addr, _, err := moneroClient.GenerateSubaddress(0, "internetzero-payout"); err == nil {
			id.PayoutAddress = addr
		}
	}

	_ = SaveIdentity(dataDir, id, helper)

	client := NewPredictionClient(dataDir, id, helper, i2pNet, moneroClient, reader)
	client.Run()
}


