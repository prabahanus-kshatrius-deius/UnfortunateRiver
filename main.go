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
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-i2p/go-sam-go"
	"github.com/go-i2p/i2pkeys"
	"github.com/icholy/digest"
	"gitlab.com/moneropay/go-monero/walletrpc"
	"golang.org/x/crypto/scrypt"
)

// ============================================================================
// PROTOCOL CONSTANTS & CONFIGURATION
// ============================================================================

const (
	GenesisHash = "InternetZero-PredictionMarket-v2.0"

	// Economic & Fee Parameters
	OracleFeePercent            = 1
	MultisigThreshold           = 2
	MultisigTotalKeys           = 3
	PiconerosPerXMR      uint64 = 1_000_000_000_000 // 1 XMR = 10^12 piconeros
	MinBetSizePiconero   uint64 = 1                 // 0.000000000001 XMR (1 piconero)
	MinOracleStakePiconero uint64 = 500_000_000_000 // 0.50 XMR referee/oracle security deposit
	ConfirmationAmountThreshold uint64 = 1_000_000_000_000 // 1.00 XMR
	EstimatedTxFeePiconero uint64 = 100_000_000    // 0.0001 XMR reserved for Monero miner fee
	MaxAcceptableFeePiconero uint64 = 5_000_000_000 // 0.005 XMR max fee guard

	// Consensus & Timing Parameters
	OracleQuorum          = 2
	DefaultOracleCount    = 3
	DisputeWindowBlocks   = 144  // ~4.8 hours at ~2 min/block
	FallbackTimeoutBlocks = 2160 // ~72 hours at ~2 min/block
	FundingTimeoutHours   = 24
	NonceReplayWindow     = 15 * time.Minute
	MaxNonceEntries       = 50000
	MaxMessageBytes       = 1 << 20 // 1 MiB network message cap
	MaxConcurrentConns    = 64

	// Kademlia DHT Parameters
	KademliaBucketSize = 20
	KademliaAlpha      = 3
	NodeIDBits         = 160
	DHTRecordTTL       = 24 * time.Hour

	// Default Endpoints
	DefaultSAMAddr       = "127.0.0.1:7656"
	DefaultWalletRPCAddr = "http://127.0.0.1:18082/json_rpc"
	DefaultDaemonRPCAddr = "http://127.0.0.1:18081/json_rpc"
	MoneroRPCTimeout     = 30 * time.Second
)

var (
	i2pB32Regex = regexp.MustCompile(`^[a-z2-7]{52}\.b32\.i2p$`)
	vaultIDRegex = regexp.MustCompile(`^[a-fA-F0-9]{16,64}$`)
)

// ============================================================================
// CRYPTOGRAPHY & IDENTITY PERSISTENCE
// ============================================================================

type CryptoHelper struct {
	mu   sync.Mutex
	key  []byte
	salt []byte
}

func NewCryptoHelper(password string, salt []byte) (*CryptoHelper, error) {
	if len(salt) == 0 {
		salt = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return nil, fmt.Errorf("failed to generate salt: %w", err)
		}
	} else {
		saltCopy := make([]byte, len(salt))
		copy(saltCopy, salt)
		salt = saltCopy
	}
	key, err := scrypt.Key([]byte(password), salt, 32768, 8, 1, 32)
	if err != nil {
		return nil, fmt.Errorf("scrypt key derivation failed: %w", err)
	}
	return &CryptoHelper{key: key, salt: salt}, nil
}

func (c *CryptoHelper) Encrypt(plaintext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	block, err := aes.NewCipher(c.key)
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
	out := make([]byte, len(c.salt)+len(ciphertext))
	copy(out, c.salt)
	copy(out[len(c.salt):], ciphertext)
	return out, nil
}

func DecryptWithPassword(password string, data []byte) ([]byte, *CryptoHelper, error) {
	if len(data) < 32 {
		return nil, nil, errors.New("encrypted data too short")
	}
	salt := make([]byte, 32)
	copy(salt, data[:32])
	helper, err := NewCryptoHelper(password, salt)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(helper.key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(data[32:]) < nonceSize {
		return nil, nil, errors.New("ciphertext too short")
	}
	nonce, ciphertext := data[32:32+nonceSize], data[32+nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("decryption failed (wrong password or corrupt file): %w", err)
	}
	return plaintext, helper, nil
}

type PersistedIdentity struct {
	mu                 sync.RWMutex `json:"-"`
	PubKeyHex          string       `json:"pub_key_hex"`
	PrivKeyHex         string       `json:"priv_key_hex"`
	I2PAddress         string       `json:"i2p_address"`
	I2PKeysBase64      string       `json:"i2p_keys_base64"`
	MoneroPayoutAddr   string       `json:"monero_payout_addr"`
	IsOracle           bool         `json:"is_oracle"`
	OracleStake        uint64       `json:"oracle_stake"`
	OracleStakeTxID    string       `json:"oracle_stake_txid,omitempty"`
	OracleStakeProof   string       `json:"oracle_stake_proof,omitempty"`
	KnownPeers         []string     `json:"known_peers"`
	ActiveMarkets      []string     `json:"active_markets"`
	Vaults             map[string]*MultisigVault `json:"vaults"`
	OracleReputation   map[string]*OracleRep     `json:"oracle_reputation,omitempty"`
}

func CreateNewIdentity(payoutAddr string) (*PersistedIdentity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &PersistedIdentity{
		PubKeyHex:        hex.EncodeToString(pub),
		PrivKeyHex:       hex.EncodeToString(priv),
		MoneroPayoutAddr: payoutAddr,
		KnownPeers:       []string{},
		ActiveMarkets:    []string{},
		Vaults:           make(map[string]*MultisigVault),
		OracleReputation: make(map[string]*OracleRep),
	}, nil
}

func LoadIdentity(dataDir, password string) (*PersistedIdentity, *CryptoHelper, error) {
	path := filepath.Join(dataDir, "identity.enc")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	plain, helper, err := DecryptWithPassword(password, raw)
	if err != nil {
		return nil, nil, err
	}
	var id PersistedIdentity
	if err := json.Unmarshal(plain, &id); err != nil {
		return nil, nil, fmt.Errorf("corrupt identity JSON: %w", err)
	}
	if id.Vaults == nil {
		id.Vaults = make(map[string]*MultisigVault)
	}
	if id.OracleReputation == nil {
		id.OracleReputation = make(map[string]*OracleRep)
	}
	return &id, helper, nil
}

func SaveIdentity(dataDir string, id *PersistedIdentity, helper *CryptoHelper) error {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	id.mu.RLock()
	plain, err := json.MarshalIndent(id, "", "  ")
	id.mu.RUnlock()
	if err != nil {
		return err
	}
	encrypted, err := helper.Encrypt(plain)
	if err != nil {
		return err
	}
	path := filepath.Join(dataDir, "identity.enc")
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(encrypted); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func ExportRecoveryBundle(dataDir, exportPath, password string, id *PersistedIdentity) error {
	helper, err := NewCryptoHelper(password, nil)
	if err != nil {
		return err
	}
	id.mu.RLock()
	plain, err := json.MarshalIndent(id, "", "  ")
	id.mu.RUnlock()
	if err != nil {
		return err
	}
	enc, err := helper.Encrypt(plain)
	if err != nil {
		return err
	}
	return os.WriteFile(exportPath, enc, 0600)
}

// ============================================================================
// DOMAIN MODELS
// ============================================================================

type OracleRep struct {
	PubKey        string `json:"pub_key"`
	AccurateVotes uint64 `json:"accurate_votes"`
	MissedRounds  uint64 `json:"missed_rounds"`
	Slashed       bool   `json:"slashed"`
}

type OraclePoolInfo struct {
	PubKey      string `json:"pub_key"`
	I2PAddress  string `json:"i2p_address"`
	MoneroAddr  string `json:"monero_addr"`
	StakeAmount uint64 `json:"stake_amount"`
	StakeTxID   string `json:"stake_txid"`
	StakeProof  string `json:"stake_proof"`
	Timestamp   int64  `json:"timestamp"`
	Signature   string `json:"signature"`
}

func (o *OraclePoolInfo) CanonicalBytes() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%d|%s|%d", o.PubKey, o.I2PAddress, o.MoneroAddr, o.StakeAmount, o.StakeTxID, o.Timestamp))
}

type Market struct {
	MarketID               string   `json:"market_id"`
	Question               string   `json:"question"`
	Category               string   `json:"category"`
	Tags                   []string `json:"tags"`
	MarketType             string   `json:"market_type"` // "binary", "categorical", "scalar"
	Outcomes               []string `json:"outcomes"`    // e.g. ["YES", "NO"]
	ScalarMin              float64  `json:"scalar_min,omitempty"`
	ScalarMax              float64  `json:"scalar_max,omitempty"`
	ScalarUnit             string   `json:"scalar_unit,omitempty"`
	MakerPubKey            string   `json:"maker_pub_key"`
	MakerI2P               string   `json:"maker_i2p"`
	MakerMoneroAddr        string   `json:"maker_monero_addr"`
	TotalLiquidityPiconero uint64   `json:"total_liquidity_piconero"`
	MatchedLiquidity       uint64   `json:"matched_liquidity_piconero"`
	MinBetPiconero         uint64   `json:"min_bet_piconero"`
	OddsNumerator          uint64   `json:"odds_numerator"`
	OddsDenominator        uint64   `json:"odds_denominator"`
	CloseBlockHeight       uint64   `json:"close_block_height"`
	SelectedOracles        []string `json:"selected_oracles"`
	OracleI2PAddrs         []string `json:"oracle_i2p_addrs"`
	CreatedAt              int64    `json:"created_at"`
	Status                 string   `json:"status"` // "OPEN", "MATCHED", "RESOLVED", "DISPUTED", "SETTLED"
	Signature              string   `json:"signature"`
}

func (m *Market) CanonicalBytes() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%s|%d|%d|%d|%s|%d",
		m.MarketID, m.Question, m.MarketType, strings.Join(m.Outcomes, ","),
		m.TotalLiquidityPiconero, m.OddsNumerator, m.OddsDenominator, m.MakerPubKey, m.CreatedAt))
}

type MultisigVault struct {
	VaultID              string            `json:"vault_id"`
	MarketID             string            `json:"market_id"`
	WalletName           string            `json:"wallet_name"`
	VaultAddress         string            `json:"vault_address"`
	MakerPubKey          string            `json:"maker_pub_key"`
	MakerI2P             string            `json:"maker_i2p"`
	MakerMoneroAddr      string            `json:"maker_monero_addr"`
	MakerWagerPiconero   uint64            `json:"maker_wager_piconero"`
	BettorPubKey         string            `json:"bettor_pub_key"`
	BettorI2P            string            `json:"bettor_i2p"`
	BettorMoneroAddr     string            `json:"bettor_monero_addr"`
	BettorWagerPiconero  uint64            `json:"bettor_wager_piconero"`
	BettorChoice         string            `json:"bettor_choice"`
	OraclePubKeys        []string          `json:"oracle_pub_keys"`
	OracleI2PAddrs       []string          `json:"oracle_i2p_addrs"`
	OracleMoneroAddr     string            `json:"oracle_monero_addr"`
	MakerFunded          bool              `json:"maker_funded"`
	MakerTxID            string            `json:"maker_txid"`
	BettorFunded         bool              `json:"bettor_funded"`
	BettorTxID           string            `json:"bettor_txid"`
	MultisigReady        bool              `json:"multisig_ready"`
	MultisigRound        int               `json:"multisig_round"`
	LocalPrepareInfo     string            `json:"local_prepare_info,omitempty"`
	PeerRoundInfos       map[string]string `json:"peer_round_infos,omitempty"`
	CreatedAt            int64             `json:"created_at"`
	Status               string            `json:"status"` // "INIT", "KEY_EXCHANGE", "FUNDING", "FUNDED", "DISPUTED", "SETTLED", "REFUNDED"
	PayoutTxID           string            `json:"payout_txid,omitempty"`
}

type OracleVote struct {
	MarketID    string  `json:"market_id"`
	OraclePub   string  `json:"oracle_pub"`
	Outcome     string  `json:"outcome"`
	ScalarValue float64 `json:"scalar_value,omitempty"`
	BlockHeight uint64  `json:"block_height"`
	Timestamp   int64   `json:"timestamp"`
	Signature   string  `json:"signature"`
}

func (v *OracleVote) CanonicalBytes() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%.6f|%d|%d", v.MarketID, v.OraclePub, v.Outcome, v.ScalarValue, v.BlockHeight, v.Timestamp))
}

type ResolutionProof struct {
	MarketID            string       `json:"market_id"`
	WinningOutcome      string       `json:"winning_outcome"`
	ScalarResult        float64      `json:"scalar_result,omitempty"`
	ResolvedBlockHeight uint64       `json:"resolved_block_height"`
	DisputeDeadline     uint64       `json:"dispute_deadline_block"`
	Votes               []OracleVote `json:"votes"`
	Timestamp           int64        `json:"timestamp"`
}

type DisputeProof struct {
	MarketID     string `json:"market_id"`
	Challenger   string `json:"challenger_pub"`
	Reason       string `json:"reason"`
	EvidenceHash string `json:"evidence_hash"`
	BlockHeight  uint64 `json:"block_height"`
	Timestamp    int64  `json:"timestamp"`
	Signature    string `json:"signature"`
}

func (d *DisputeProof) CanonicalBytes() []byte {
	return []byte(fmt.Sprintf("DISPUTE|%s|%s|%s|%d|%d", d.MarketID, d.Challenger, d.EvidenceHash, d.BlockHeight, d.Timestamp))
}

type PayoutPackage struct {
	VaultID       string           `json:"vault_id"`
	MarketID      string           `json:"market_id"`
	TxDataHex     string           `json:"tx_data_hex"`
	WinnerAddress string           `json:"winner_address"`
	WinnerAmount  uint64           `json:"winner_amount"`
	OracleAddress string           `json:"oracle_address"`
	OracleAmount  uint64           `json:"oracle_amount"`
	Proof         *ResolutionProof `json:"proof,omitempty"`
	Nonce         string           `json:"nonce"`
	Timestamp     int64            `json:"timestamp"`
	SenderPubKey  string           `json:"sender_pub_key"`
	Signature     string           `json:"signature"`
}

func (p *PayoutPackage) CanonicalBytes() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%s|%d|%s|%d|%s|%d",
		p.VaultID, p.MarketID, sha256Hash([]byte(p.TxDataHex)), p.WinnerAddress, p.WinnerAmount,
		p.OracleAddress, p.OracleAmount, p.Nonce, p.Timestamp))
}

type SettlementReceipt struct {
	VaultID        string           `json:"vault_id"`
	MarketID       string           `json:"market_id"`
	Question       string           `json:"question"`
	MakerTxID      string           `json:"maker_txid"`
	BettorTxID     string           `json:"bettor_txid"`
	PayoutTxID     string           `json:"payout_txid"`
	WinnerAddress  string           `json:"winner_address"`
	WinnerAmount   uint64           `json:"winner_amount"`
	OracleAddress  string           `json:"oracle_address"`
	OracleAmount   uint64           `json:"oracle_amount"`
	Resolution     *ResolutionProof `json:"resolution,omitempty"`
	GeneratedAt    int64            `json:"generated_at"`
}

// ============================================================================
// UTILITY, PARSING, NONCE & SIGNATURE HELPERS
// ============================================================================

func sha256Hash(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func sha256HashToID(key string) [20]byte {
	h := sha256.Sum256([]byte(key))
	var id [20]byte
	copy(id[:], h[:20])
	return id
}

func randomNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("CSPRNG failure: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func isValidI2PAddress(addr string) bool {
	return i2pB32Regex.MatchString(strings.ToLower(strings.TrimSpace(addr)))
}

func isValidVaultID(id string) bool {
	return vaultIDRegex.MatchString(id)
}

func parseXMRToPiconero(input string) (uint64, error) {
	s := strings.TrimSpace(input)
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, errors.New("amount must be a non-negative decimal")
	}
	rat, ok := new(big.Rat).SetString(s)
	if !ok {
		return 0, fmt.Errorf("invalid XMR decimal format: %q", input)
	}
	scale := new(big.Rat).SetUint64(PiconerosPerXMR)
	scaled := new(big.Rat).Mul(rat, scale)
	if !scaled.IsInt() {
		return 0, errors.New("precision exceeds 12 decimal places (1 piconero)")
	}
	num := scaled.Num()
	if !num.IsUint64() {
		return 0, errors.New("amount overflows uint64")
	}
	return num.Uint64(), nil
}

func formatPiconeroToXMR(piconero uint64) string {
	whole := piconero / PiconerosPerXMR
	frac := piconero % PiconerosPerXMR
	return fmt.Sprintf("%d.%012d XMR", whole, frac)
}

func signData(privHex string, data []byte) (string, error) {
	privBytes, err := hex.DecodeString(privHex)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return "", errors.New("invalid ed25519 private key")
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), data)
	return hex.EncodeToString(sig), nil
}

func verifySignature(pubHex string, data []byte, sigHex string) bool {
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubBytes), data, sigBytes)
}

type NonceTracker struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewNonceTracker() *NonceTracker {
	return &NonceTracker{seen: make(map[string]time.Time)}
}

func (nt *NonceTracker) CheckAndMark(nonce string, ts int64) bool {
	if nonce == "" {
		return false
	}
	msgTime := time.Unix(ts, 0)
	now := time.Now()
	if now.Sub(msgTime) > NonceReplayWindow || msgTime.Sub(now) > 5*time.Minute {
		return false
	}
	nt.mu.Lock()
	defer nt.mu.Unlock()
	if len(nt.seen) >= MaxNonceEntries {
		for k, t := range nt.seen {
			if now.Sub(t) > NonceReplayWindow {
				delete(nt.seen, k)
			}
		}
		if len(nt.seen) >= MaxNonceEntries {
			// Evict oldest quarter if still full
			count := 0
			for k := range nt.seen {
				delete(nt.seen, k)
				count++
				if count >= MaxNonceEntries/4 {
					break
				}
			}
		}
	}
	if _, exists := nt.seen[nonce]; exists {
		return false
	}
	nt.seen[nonce] = now
	return true
}

// ============================================================================
// SIGNED DHT RECORD ENVELOPE & KADEMLIA DHT
// ============================================================================

type DHTRecord struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	OwnerPub  string `json:"owner_pub"`
	Version   int64  `json:"version"`
	ExpiresAt int64  `json:"expires_at"`
	Signature string `json:"signature"`
}

func (r *DHTRecord) CanonicalBytes() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%d|%d", r.Key, r.Value, r.OwnerPub, r.Version, r.ExpiresAt))
}

func (r *DHTRecord) IsValid() bool {
	if r.Key == "" || r.OwnerPub == "" || r.ExpiresAt < time.Now().Unix() {
		return false
	}
	return verifySignature(r.OwnerPub, r.CanonicalBytes(), r.Signature)
}

type PeerNode struct {
	ID         [20]byte `json:"id"`
	I2PAddress string   `json:"i2p_address"`
	LastSeen   int64    `json:"last_seen"`
}

type KBucket struct {
	mu    sync.Mutex
	peers []*PeerNode
	max   int
}

func NewKBucket(max int) *KBucket {
	if max <= 0 {
		max = KademliaBucketSize
	}
	return &KBucket{max: max}
}

func (b *KBucket) Add(peer *PeerNode) {
	if peer == nil || !isValidI2PAddress(peer.I2PAddress) {
		return
	}
	expectedID := sha256HashToID(peer.I2PAddress)
	if peer.ID != expectedID {
		return // Prevent routing table poisoning: ID must match hash(I2PAddress)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
    	for i, existing := range b.peers {
		if existing.ID == peer.ID {
			existing.LastSeen = peer.LastSeen
			b.peers = append(append(b.peers[:i], b.peers[i+1:]...), existing)
			return
		}
	}
	if len(b.peers) < b.max {
		b.peers = append(b.peers, peer)
		return
	}
	if len(b.peers) > 0 {
		b.peers = append(b.peers[1:], peer)
	}
}

func (b *KBucket) Peers() []*PeerNode {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]*PeerNode, len(b.peers))
	copy(out, b.peers)
	return out
}

type RateLimiter struct {
	mu       sync.Mutex
	requests map[string][]time.Time
	limit    int
	window   time.Duration
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		requests: make(map[string][]time.Time),
		limit:    limit,
		window:   window,
	}
}

func (rl *RateLimiter) Allow(peer string) bool {
	if peer == "" {
		peer = "__anonymous__"
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	if len(rl.requests) > 10000 {
		for k, times := range rl.requests {
			if len(times) == 0 || now.Sub(times[len(times)-1]) > rl.window {
				delete(rl.requests, k)
			}
		}
	}
	var valid []time.Time
	for _, t := range rl.requests[peer] {
		if now.Sub(t) < rl.window {
			valid = append(valid, t)
		}
	}
	if len(valid) >= rl.limit {
		rl.requests[peer] = valid
		return false
	}
	rl.requests[peer] = append(valid, now)
	return true
}

type SessionData struct {
	mu      sync.RWMutex
	records map[string]*DHTRecord
}

func NewSessionData() *SessionData {
	return &SessionData{records: make(map[string]*DHTRecord)}
}

func (s *SessionData) StoreRecord(rec *DHTRecord) bool {
	if rec == nil || !rec.IsValid() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.records[rec.Key]; ok {
		if existing.OwnerPub != rec.OwnerPub || rec.Version <= existing.Version {
			return false
		}
	}
	s.records[rec.Key] = rec
	return true
}

func (s *SessionData) GetRecord(key string) (*DHTRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[key]
	if !ok || rec.ExpiresAt < time.Now().Unix() {
		return nil, false
	}
	return rec, true
}

func (s *SessionData) GetByPrefix(prefix string) []*DHTRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().Unix()
	var out []*DHTRecord
	for k, rec := range s.records {
		if strings.HasPrefix(k, prefix) && rec.ExpiresAt >= now {
			out = append(out, rec)
		}
	}
	return out
}

type DHTMessage struct {
	Type     string       `json:"type"`
	Sender   string       `json:"sender"`
	TargetID string       `json:"target_id,omitempty"`
	Key      string       `json:"key,omitempty"`
	Record   *DHTRecord   `json:"record,omitempty"`
	Records  []*DHTRecord `json:"records,omitempty"`
	Peers    []*PeerNode  `json:"peers,omitempty"`
	Payload  string       `json:"payload,omitempty"`
}

type NetworkTransport interface {
	LocalAddress() string
	DialPeer(ctx context.Context, addr string) (net.Conn, error)
	StartListener(ctx context.Context, handler func(net.Conn)) error
	Close() error
}

type KademliaDHT struct {
	localID     [20]byte
	localAddr   string
	buckets     [NodeIDBits]*KBucket
	session     *SessionData
	transport   NetworkTransport
	rateLimiter *RateLimiter
	handlersMu  sync.RWMutex
	handlers    map[string]func(DHTMessage) (*DHTMessage, error)
	stopOnce    sync.Once
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewKademliaDHT(localAddr string, transport NetworkTransport) *KademliaDHT {
	d := &KademliaDHT{
		localID:     sha256HashToID(localAddr),
		localAddr:   localAddr,
		session:     NewSessionData(),
		transport:   transport,
		rateLimiter: NewRateLimiter(120, time.Minute),
		handlers:    make(map[string]func(DHTMessage) (*DHTMessage, error)),
		stopCh:      make(chan struct{}),
	}
	for i := 0; i < NodeIDBits; i++ {
		d.buckets[i] = NewKBucket(KademliaBucketSize)
	}
	return d
}

func (d *KademliaDHT) RegisterHandler(msgType string, h func(DHTMessage) (*DHTMessage, error)) {
	d.handlersMu.Lock()
	defer d.handlersMu.Unlock()
	d.handlers[msgType] = h
}

func (d *KademliaDHT) getBucketIndex(target [20]byte) int {
	for i := 0; i < 20; i++ {
		xor := d.localID[i] ^ target[i]
		if xor != 0 {
			for bit := 7; bit >= 0; bit-- {
				if (xor>>bit)&1 != 0 {
					return (19-i)*8 + bit
				}
			}
		}
	}
	return 0
}

func xorDistance(a, b [20]byte) [20]byte {
	var res [20]byte
	for i := 0; i < 20; i++ {
		res[i] = a[i] ^ b[i]
	}
	return res
}

func lessDistance(a, b [20]byte) bool {
	for i := 0; i < 20; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func (d *KademliaDHT) AddPeer(addr string) {
	if !isValidI2PAddress(addr) || addr == d.localAddr {
		return
	}
	id := sha256HashToID(addr)
	idx := d.getBucketIndex(id)
	d.buckets[idx].Add(&PeerNode{
		ID:         id,
		I2PAddress: addr,
		LastSeen:   time.Now().Unix(),
	})
}

func (d *KademliaDHT) FindClosest(target [20]byte, count int) []*PeerNode {
	var all []*PeerNode
	for i := 0; i < NodeIDBits; i++ {
		all = append(all, d.buckets[i].Peers()...)
	}
	sort.Slice(all, func(i, j int) bool {
		return lessDistance(xorDistance(all[i].ID, target), xorDistance(all[j].ID, target))
	})
	if len(all) > count {
		all = all[:count]
	}
	return all
}

func (d *KademliaDHT) SendDirect(ctx context.Context, peerAddr string, msg DHTMessage) (*DHTMessage, error) {
	if d.transport == nil {
		return nil, errors.New("network transport unavailable (offline mode)")
	}
	msg.Sender = d.localAddr
	conn, err := d.transport.DialPeer(ctx, peerAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := json.NewEncoder(conn).Encode(msg); err != nil {
		return nil, err
	}
	var resp DHTMessage
	if err := json.NewDecoder(io.LimitReader(conn, MaxMessageBytes)).Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (d *KademliaDHT) iterativeLookup(ctx context.Context, target [20]byte) []*PeerNode {
	shortlist := d.FindClosest(target, KademliaBucketSize)
	queried := make(map[string]bool)
	for round := 0; round < 3; round++ {
		var toQuery []*PeerNode
		for _, p := range shortlist {
			if !queried[p.I2PAddress] {
				toQuery = append(toQuery, p)
				queried[p.I2PAddress] = true
				if len(toQuery) >= KademliaAlpha {
					break
				}
			}
		}
		if len(toQuery) == 0 {
			break
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, p := range toQuery {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				resp, err := d.SendDirect(ctx, addr, DHTMessage{
					Type:     "FIND_NODE",
					TargetID: hex.EncodeToString(target[:]),
				})
				if err != nil || resp == nil {
					return
				}
				mu.Lock()
				for _, np := range resp.Peers {
					d.AddPeer(np.I2PAddress)
					shortlist = append(shortlist, np)
				}
				mu.Unlock()
			}(p.I2PAddress)
		}
		wg.Wait()
		sort.Slice(shortlist, func(i, j int) bool {
			return lessDistance(xorDistance(shortlist[i].ID, target), xorDistance(shortlist[j].ID, target))
		})
		if len(shortlist) > KademliaBucketSize {
			shortlist = shortlist[:KademliaBucketSize]
		}
	}
	return shortlist
}

func (d *KademliaDHT) StoreSigned(ctx context.Context, key, value, pubHex, privHex string) error {
	now := time.Now().Unix()
	rec := &DHTRecord{
		Key:       key,
		Value:     value,
		OwnerPub:  pubHex,
		Version:   now,
		ExpiresAt: time.Now().Add(DHTRecordTTL).Unix(),
	}
	sig, err := signData(privHex, rec.CanonicalBytes())
	if err != nil {
		return err
	}
	rec.Signature = sig
	d.session.StoreRecord(rec)

	if d.transport == nil {
		return nil
	}
	peers := d.iterativeLookup(ctx, sha256HashToID(key))
	if len(peers) > KademliaAlpha*2 {
		peers = peers[:KademliaAlpha*2]
	}
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			_, _ = d.SendDirect(ctx, addr, DHTMessage{Type: "STORE", Record: rec})
		}(p.I2PAddress)
	}
	wg.Wait()
	return nil
}

func (d *KademliaDHT) GetValue(ctx context.Context, key string) (string, bool) {
	if rec, ok := d.session.GetRecord(key); ok {
		return rec.Value, true
	}
	if d.transport == nil {
		return "", false
	}
	peers := d.iterativeLookup(ctx, sha256HashToID(key))
	for _, p := range peers {
		resp, err := d.SendDirect(ctx, p.I2PAddress, DHTMessage{Type: "GET", Key: key})
		if err == nil && resp != nil && resp.Record != nil && resp.Record.Key == key {
			if d.session.StoreRecord(resp.Record) {
				return resp.Record.Value, true
			}
		}
	}
	return "", false
}

func (d *KademliaDHT) GetValuesWithPrefix(ctx context.Context, prefix string) map[string]string {
	out := make(map[string]string)
	for _, rec := range d.session.GetByPrefix(prefix) {
		out[rec.Key] = rec.Value
	}
	if d.transport == nil {
		return out
	}
	peers := d.FindClosest(d.localID, KademliaAlpha*2)
	for _, p := range peers {
		resp, err := d.SendDirect(ctx, p.I2PAddress, DHTMessage{Type: "GET_PREFIX", Key: prefix})
		if err == nil && resp != nil {
			for _, rec := range resp.Records {
				if rec != nil && strings.HasPrefix(rec.Key, prefix) && d.session.StoreRecord(rec) {
					out[rec.Key] = rec.Value
				}
			}
		}
	}
	return out
}

func (d *KademliaDHT) HandleConnection(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	remoteKey := conn.RemoteAddr().String()
	if !d.rateLimiter.Allow(remoteKey) {
		return
	}
	var msg DHTMessage
	if err := json.NewDecoder(io.LimitReader(conn, MaxMessageBytes)).Decode(&msg); err != nil {
		return
	}
	if !d.rateLimiter.Allow(msg.Sender) {
		return
	}
	if msg.Sender != "" {
		d.AddPeer(msg.Sender)
	}

	var resp *DHTMessage
	switch msg.Type {
	case "PING":
		resp = &DHTMessage{Type: "PONG", Sender: d.localAddr}
	case "FIND_NODE":
		var target [20]byte
		if b, err := hex.DecodeString(msg.TargetID); err == nil && len(b) == 20 {
			copy(target[:], b)
		}
		resp = &DHTMessage{Type: "NODES", Sender: d.localAddr, Peers: d.FindClosest(target, KademliaBucketSize)}
	case "STORE":
		ok := d.session.StoreRecord(msg.Record)
		status := "REJECTED"
		if ok {
			status = "OK"
		}
		resp = &DHTMessage{Type: "STORE_ACK", Sender: d.localAddr, Payload: status}
	case "GET":
		rec, _ := d.session.GetRecord(msg.Key)
		resp = &DHTMessage{Type: "GET_RESP", Sender: d.localAddr, Record: rec}
	case "GET_PREFIX":
		recs := d.session.GetByPrefix(msg.Key)
		resp = &DHTMessage{Type: "GET_PREFIX_RESP", Sender: d.localAddr, Records: recs}
	default:
		d.handlersMu.RLock()
		h, exists := d.handlers[msg.Type]
		d.handlersMu.RUnlock()
		if exists {
			var err error
			resp, err = h(msg)
			if err != nil {
				resp = &DHTMessage{Type: "ERROR", Sender: d.localAddr, Payload: err.Error()}
			}
		}
	}
	if resp != nil {
		_ = json.NewEncoder(conn).Encode(resp)
	}
}

func (d *KademliaDHT) Stop() {
	d.stopOnce.Do(func() {
		close(d.stopCh)
	})
	d.wg.Wait()
}

// ============================================================================
// I2P NETWORK TRANSPORT (github.com/go-i2p/go-sam-go)
// ============================================================================

type I2PNetwork struct {
	sam     *sam3.SAM
	session *sam3.StreamSession
	keys    i2pkeys.I2PKeys
	mu      sync.Mutex
	stopped bool
	sem     chan struct{}
}

func NewI2PNetwork(samAddr, persistedKeysB64 string) (*I2PNetwork, error) {
	sam, err := sam3.NewSAM(samAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to I2P SAM bridge at %s: %w", samAddr, err)
	}
	var keys i2pkeys.I2PKeys
	if persistedKeysB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(persistedKeysB64)
		if err == nil {
			if k, err := i2pkeys.LoadKeysIncompat(bytes.NewReader(decoded)); err == nil {
				keys = k
			}
		}
	}
	if keys.Address == "" {
		keys, err = sam.NewKeys()
		if err != nil {
			_ = sam.Close()
			return nil, fmt.Errorf("failed to generate I2P keys: %w", err)
		}
	}
	tunName := fmt.Sprintf("iz-%d", time.Now().UnixNano()%100000)
	session, err := sam.NewStreamSession(tunName, keys, sam3.Options_Medium)
	if err != nil {
		_ = sam.Close()
		return nil, fmt.Errorf("failed to create I2P stream session: %w", err)
	}
	return &I2PNetwork{
		sam:     sam,
		session: session,
		keys:    keys,
		sem:     make(chan struct{}, MaxConcurrentConns),
	}, nil
}

func (i *I2PNetwork) LocalAddress() string {
	return i.keys.Addr().Base32()
}

func (i *I2PNetwork) ExportKeysBase64() string {
	var buf bytes.Buffer
	if err := i2pkeys.StoreKeysIncompat(i.keys, &buf); err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func (i *I2PNetwork) DialPeer(ctx context.Context, b32Addr string) (net.Conn, error) {
	addr, err := i2pkeys.Lookup(b32Addr)
	if err != nil {
		return nil, err
	}
	return i.session.DialI2P(addr)
}

func (i *I2PNetwork) StartListener(ctx context.Context, handler func(net.Conn)) error {
	ln, err := i.session.Listen()
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = i.Close()
		_ = ln.Close()
	}()
	backoff := 100 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			i.mu.Lock()
			stopped := i.stopped
			i.mu.Unlock()
			if stopped || ctx.Err() != nil {
				return nil
			}
			log.Printf("I2P accept error: %v (backing off %s)", err, backoff)
			time.Sleep(backoff)
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 100 * time.Millisecond
		select {
		case i.sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-i.sem }()
				handler(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (i *I2PNetwork) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.stopped {
		return nil
	}
	i.stopped = true
	if i.session != nil {
		_ = i.session.Close()
	}
	if i.sam != nil {
		return i.sam.Close()
	}
	return nil
}

// ============================================================================
// MONERO PER-VAULT 2-OF-3 MULTISIG CLIENT
// ============================================================================

type MoneroClient struct {
	mu           sync.Mutex
	walletRPC    *walletrpc.Client
	daemonRPCURL string
	walletPass   string
	httpClient   *http.Client
}

func NewMoneroClient(walletRPCURL, daemonRPCURL, rpcUser, rpcPass, walletPass string) (*MoneroClient, error) {
	httpClient := &http.Client{Timeout: MoneroRPCTimeout}
	if rpcUser != "" || rpcPass != "" {
		httpClient.Transport = &digest.Transport{
			Username: rpcUser,
			Password: rpcPass,
		}
	}
	client := walletrpc.New(walletrpc.Config{
		Address: walletRPCURL,
		Client:  httpClient,
	})
	mc := &MoneroClient{
		walletRPC:    client,
		daemonRPCURL: daemonRPCURL,
		walletPass:   walletPass,
		httpClient:   httpClient,
	}
	// Verify daemon connectivity instead of GetBalance (no wallet is open yet under --wallet-dir)
	if _, err := mc.GetBlockHeight(); err != nil {
		return nil, fmt.Errorf("monero daemon RPC check failed at %s: %w", daemonRPCURL, err)
	}
	return mc, nil
}

func (m *MoneroClient) withVaultWallet(walletName string, fn func(context.Context) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	_ = m.walletRPC.CloseWallet(ctx)
	err := m.walletRPC.OpenWallet(ctx, &walletrpc.OpenWalletRequest{
		Filename: walletName,
		Password: m.walletPass,
	})
	if err != nil {
		err = m.walletRPC.CreateWallet(ctx, &walletrpc.CreateWalletRequest{
			Filename: walletName,
			Password: m.walletPass,
			Language: "English",
		})
		if err != nil {
			return fmt.Errorf("failed to open or create vault wallet %s: %w", walletName, err)
		}
	}
	defer func() {
		_ = m.walletRPC.Store(ctx)
	}()
	return fn(ctx)
}

func (m *MoneroClient) GetBlockHeight() (uint64, error) {
	body := []byte(`{"jsonrpc":"2.0","id":"0","method":"get_info"}`)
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
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("daemon RPC returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Result struct {
			Height uint64 `json:"height"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxMessageBytes)).Decode(&parsed); err != nil {
		return 0, err
	}
	return parsed.Result.Height, nil
}

func (m *MoneroClient) PrepareMultisig(walletName string) (string, error) {
	var info string
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		resp, err := m.walletRPC.PrepareMultisig(ctx, &walletrpc.PrepareMultisigRequest{})
		if err != nil {
			return err
		}
		info = resp.MultisigInfo
		return nil
	})
	return info, err
}

func (m *MoneroClient) Make2of3Multisig(walletName string, peerInfos []string) (string, string, error) {
	var address, info string
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		resp, err := m.walletRPC.MakeMultisig(ctx, &walletrpc.MakeMultisigRequest{
			MultisigInfo: peerInfos,
			Threshold:    MultisigThreshold,
			Password:     m.walletPass,
		})
		if err != nil {
			return err
		}
		address = resp.Address
		info = resp.MultisigInfo
		return nil
	})
	return address, info, err
}

func (m *MoneroClient) ExchangeMultisigKeys(walletName string, peerInfos []string) (string, string, error) {
	var address, info string
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		resp, err := m.walletRPC.ExchangeMultisigKeys(ctx, &walletrpc.ExchangeMultisigKeysRequest{
			MultisigInfo: peerInfos,
			Password:     m.walletPass,
		})
		if err != nil {
			return err
		}
		address = resp.Address
		info = resp.MultisigInfo
		return nil
	})
	return address, info, err
}

func (m *MoneroClient) ExportMultisigInfo(walletName string) (string, error) {
	var info string
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		resp, err := m.walletRPC.ExportMultisigInfo(ctx)
		if err != nil {
			return err
		}
		info = resp.Info
		return nil
	})
	return info, err
}

func (m *MoneroClient) ImportMultisigInfo(walletName string, infos []string) (uint64, error) {
	var nOutputs uint64
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		resp, err := m.walletRPC.ImportMultisigInfo(ctx, &walletrpc.ImportMultisigInfoRequest{
			Info: infos,
		})
		if err != nil {
			return err
		}
		nOutputs = resp.NOutputs
		return nil
	})
	return nOutputs, err
}

func (m *MoneroClient) GetVaultBalance(walletName string) (uint64, uint64, error) {
	var total, unlocked uint64
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		resp, err := m.walletRPC.GetBalance(ctx, &walletrpc.GetBalanceRequest{})
		if err != nil {
			return err
		}
		total = resp.Balance
		unlocked = resp.UnlockedBalance
		return nil
	})
	return total, unlocked, err
}

func (m *MoneroClient) VerifyPartyDeposit(walletName, txid, txKey, vaultAddr string, minExpected uint64) (uint64, uint64, error) {
	var received, confirmations uint64
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		resp, err := m.walletRPC.CheckTxKey(ctx, &walletrpc.CheckTxKeyRequest{
			Txid:    txid,
			TxKey:   txKey,
			Address: vaultAddr,
		})
		if err != nil {
			return err
		}
		if resp.Received < minExpected {
			return fmt.Errorf("deposit %d piconero is below expected %d", resp.Received, minExpected)
		}
		received = resp.Received
		confirmations = resp.Confirmations
		return nil
	})
	return received, confirmations, err
}

func (m *MoneroClient) CreateAndSignMultisigPayoutTx(walletName string, destinations []walletrpc.Destination) (string, error) {
	var signedHex string
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		trResp, err := m.walletRPC.Transfer(ctx, &walletrpc.TransferRequest{
			Destinations: destinations,
			DoNotRelay:   true,
			GetTxHex:     true,
		})
		if err != nil {
			return fmt.Errorf("transfer creation failed: %w", err)
		}
		if trResp.Fee > MaxAcceptableFeePiconero {
			return fmt.Errorf("estimated fee %d exceeds max %d", trResp.Fee, MaxAcceptableFeePiconero)
		}
		signResp, err := m.walletRPC.SignMultisig(ctx, &walletrpc.SignMultisigRequest{
			TxDataHex: trResp.MultisigTxset,
		})
		if err != nil {
			return fmt.Errorf("local SignMultisig failed: %w", err)
		}
		signedHex = signResp.TxDataHex
		return nil
	})
	return signedHex, err
}

func (m *MoneroClient) VerifyMultisigOutputs(walletName, txDataHex string, expected map[string]uint64) error {
	return m.withVaultWallet(walletName, func(ctx context.Context) error {
		resp, err := m.walletRPC.DescribeTransfer(ctx, &walletrpc.DescribeTransferRequest{
			MultisigTxset: txDataHex,
		})
		if err != nil {
			return err
		}
		if len(resp.Desc) == 0 {
			return errors.New("empty transfer description")
		}
		desc := resp.Desc[0]
		if desc.Fee > MaxAcceptableFeePiconero {
			return fmt.Errorf("miner fee %d exceeds cap %d", desc.Fee, MaxAcceptableFeePiconero)
		}
		actual := make(map[string]uint64)
		for _, rec := range desc.Recipients {
			actual[rec.Address] += rec.Amount
		}
		for addr, amt := range expected {
			if actual[addr] < amt {
				return fmt.Errorf("output mismatch for %s: got %d, want >= %d", addr, actual[addr], amt)
			}
		}
		return nil
	})
}

func (m *MoneroClient) SignAndSubmitMultisig(walletName, txDataHex string) ([]string, error) {
	var hashes []string
	err := m.withVaultWallet(walletName, func(ctx context.Context) error {
		signResp, err := m.walletRPC.SignMultisig(ctx, &walletrpc.SignMultisigRequest{
			TxDataHex: txDataHex,
		})
		if err != nil {
			return err
		}
		subResp, err := m.walletRPC.SubmitMultisig(ctx, &walletrpc.SubmitMultisigRequest{
			TxDataHex: signResp.TxDataHex,
		})
		if err != nil {
			return err
		}
		hashes = subResp.TxHashList
		return nil
	})
	return hashes, err
}

// ============================================================================
// ORACLE POOL, REPUTATION & PAYOUT MATH
// ============================================================================

func ComputePayoutSplit(totalPool uint64) (winnerAmt, oracleFee uint64, err error) {
	if totalPool <= EstimatedTxFeePiconero {
		return 0, 0, fmt.Errorf("pool %d too small to cover miner fee %d", totalPool, EstimatedTxFeePiconero)
	}
	distributable := totalPool - EstimatedTxFeePiconero
	oracleFee = (distributable * OracleFeePercent) / 100
	winnerAmt = distributable - oracleFee
	return winnerAmt, oracleFee, nil
}

func ComputeScalarSplit(totalPool uint64, val, minVal, maxVal float64) (makerAmt, bettorAmt, oracleFee uint64, err error) {
	if totalPool <= EstimatedTxFeePiconero {
		return 0, 0, 0, fmt.Errorf("pool %d too small to cover miner fee %d", totalPool, EstimatedTxFeePiconero)
	}
	if maxVal <= minVal {
		return 0, 0, 0, errors.New("invalid scalar bounds")
	}
	distributable := totalPool - EstimatedTxFeePiconero
	oracleFee = (distributable * OracleFeePercent) / 100
	net := distributable - oracleFee
	ratio := (val - minVal) / (maxVal - minVal)
	if ratio < 0 {
		ratio = 0
	} else if ratio > 1 {
		ratio = 1
	}
	bettorAmt = uint64(math.Round(float64(net) * ratio))
	if bettorAmt > net {
		bettorAmt = net
	}
	makerAmt = net - bettorAmt
	return makerAmt, bettorAmt, oracleFee, nil
}

type OracleSystem struct {
	dht      *KademliaDHT
	identity *PersistedIdentity
}

func NewOracleSystem(dht *KademliaDHT, id *PersistedIdentity) *OracleSystem {
	return &OracleSystem{dht: dht, identity: id}
}

func (o *OracleSystem) AnnounceAsOracle(ctx context.Context, stakePiconero uint64, stakeTxID, stakeProof string) error {
	if stakePiconero < MinOracleStakePiconero {
		return fmt.Errorf("referee deposit must be at least %s", formatPiconeroToXMR(MinOracleStakePiconero))
	}
	if stakeTxID == "" {
		return errors.New("stake transaction ID is required")
	}
	o.identity.mu.Lock()
	o.identity.IsOracle = true
	o.identity.OracleStake = stakePiconero
	o.identity.OracleStakeTxID = stakeTxID
	o.identity.OracleStakeProof = stakeProof
	pub := o.identity.PubKeyHex
	priv := o.identity.PrivKeyHex
	i2p := o.identity.I2PAddress
	xmr := o.identity.MoneroPayoutAddr
	o.identity.mu.Unlock()

	info := OraclePoolInfo{
		PubKey:      pub,
		I2PAddress:  i2p,
		MoneroAddr:  xmr,
		StakeAmount: stakePiconero,
		StakeTxID:   stakeTxID,
		StakeProof:  stakeProof,
		Timestamp:   time.Now().Unix(),
	}
	sig, err := signData(priv, info.CanonicalBytes())
	if err != nil {
		return err
	}
	info.Signature = sig
	b, _ := json.Marshal(info)
	return o.dht.StoreSigned(ctx, "oracle:"+pub, string(b), pub, priv)
}

func (o *OracleSystem) GetActiveOracles(ctx context.Context) []OraclePoolInfo {
	raw := o.dht.GetValuesWithPrefix(ctx, "oracle:")
	var active []OraclePoolInfo
	now := time.Now().Unix()
	o.identity.mu.RLock()
	reps := o.identity.OracleReputation
	o.identity.mu.RUnlock()

	for _, val := range raw {
		var info OraclePoolInfo
		if err := json.Unmarshal([]byte(val), &info); err != nil {
			continue
		}
		if info.StakeAmount < MinOracleStakePiconero || info.StakeTxID == "" {
			continue
		}
		if now-info.Timestamp > 86400 {
			continue
		}
		if !verifySignature(info.PubKey, info.CanonicalBytes(), info.Signature) {
			continue
		}
		if rep, ok := reps[info.PubKey]; ok && rep.Slashed {
			continue
		}
		active = append(active, info)
	}
	return active
}

func (o *OracleSystem) SelectOracles(ctx context.Context, marketID string, count int) []OraclePoolInfo {
	active := o.GetActiveOracles(ctx)
	sort.Slice(active, func(i, j int) bool {
		h1 := sha256Hash([]byte(marketID + "|" + active[i].PubKey + "|" + active[i].StakeTxID))
		h2 := sha256Hash([]byte(marketID + "|" + active[j].PubKey + "|" + active[j].StakeTxID))
		return h1 < h2
	})
	if len(active) > count {
		active = active[:count]
	}
	return active
}

// ============================================================================
// SETTLEMENT ENGINE & BACKGROUND WATCHTOWER
// ============================================================================

type SettlementEngine struct {
	dht      *KademliaDHT
	monero   *MoneroClient
	identity *PersistedIdentity
	nonces   *NonceTracker
	dataDir  string
	helper   *CryptoHelper
	stopOnce sync.Once
	stopCh   chan struct{}
}

func NewSettlementEngine(dht *KademliaDHT, monero *MoneroClient, id *PersistedIdentity, dataDir string, helper *CryptoHelper) *SettlementEngine {
	s := &SettlementEngine{
		dht:      dht,
		monero:   monero,
		identity: id,
		nonces:   NewNonceTracker(),
		dataDir:  dataDir,
		helper:   helper,
		stopCh:   make(chan struct{}),
	}
	s.registerHandlers()
	return s
}

func (s *SettlementEngine) registerHandlers() {
	s.dht.RegisterHandler("PAYOUT_HAPPY", s.handleHappyPathIncoming)
	s.dht.RegisterHandler("PAYOUT_FALLBACK", s.handleFallbackSignRequest)
	s.dht.RegisterHandler("REFUND_REQUEST", s.handleRefundRequest)
}

func (s *SettlementEngine) verifyResolutionProof(proof *ResolutionProof, m *Market) error {
	if proof == nil || m == nil {
		return errors.New("missing resolution proof or market")
	}
	if proof.MarketID != m.MarketID {
		return errors.New("resolution proof market_id mismatch")
	}
	allowed := make(map[string]bool)
	for _, pub := range m.SelectedOracles {
		allowed[pub] = true
	}
	seenOracles := make(map[string]bool)
	validCount := 0
	for _, v := range proof.Votes {
		if v.MarketID != proof.MarketID {
			continue
		}
		if len(allowed) > 0 && !allowed[v.OraclePub] {
			continue
		}
		if seenOracles[v.OraclePub] {
			continue
		}
		if !verifySignature(v.OraclePub, v.CanonicalBytes(), v.Signature) {
			continue
		}
		if v.Outcome == proof.WinningOutcome {
			seenOracles[v.OraclePub] = true
			validCount++
		}
	}
	if validCount < OracleQuorum {
		return fmt.Errorf("insufficient valid oracle votes: got %d, need %d", validCount, OracleQuorum)
	}
	return nil
}

func (s *SettlementEngine) resolveExpectedPayout(ctx context.Context, vault *MultisigVault, proof *ResolutionProof) (map[string]uint64, error) {
	rawMkt, ok := s.dht.GetValue(ctx, "listing:"+vault.MarketID)
	if !ok {
		return nil, errors.New("market not found in DHT")
	}
	var m Market
	if err := json.Unmarshal([]byte(rawMkt), &m); err != nil {
		return nil, err
	}
	if err := s.verifyResolutionProof(proof, &m); err != nil {
		return nil, err
	}
	// Enforce dispute window unless already passed
	if height, err := s.monero.GetBlockHeight(); err == nil && proof.DisputeDeadline > 0 && height < proof.DisputeDeadline {
		return nil, fmt.Errorf("dispute window active until block %d (current %d)", proof.DisputeDeadline, height)
	}
	totalPool := vault.MakerWagerPiconero + vault.BettorWagerPiconero
	expected := make(map[string]uint64)
	if m.MarketType == "scalar" {
		mAmt, bAmt, oAmt, err := ComputeScalarSplit(totalPool, proof.ScalarResult, m.ScalarMin, m.ScalarMax)
		if err != nil {
			return nil, err
		}
		expected[vault.MakerMoneroAddr] += mAmt
		expected[vault.BettorMoneroAddr] += bAmt
		expected[vault.OracleMoneroAddr] += oAmt
		return expected, nil
	}
	wAmt, oAmt, err := ComputePayoutSplit(totalPool)
	if err != nil {
		return nil, err
	}
	winnerAddr := vault.MakerMoneroAddr
	if proof.WinningOutcome == vault.BettorChoice {
		winnerAddr = vault.BettorMoneroAddr
	}
	expected[winnerAddr] += wAmt
	expected[vault.OracleMoneroAddr] += oAmt
	return expected, nil
}

func (s *SettlementEngine) handleHappyPathIncoming(msg DHTMessage) (*DHTMessage, error) {
	var pkg PayoutPackage
	if err := json.Unmarshal([]byte(msg.Payload), &pkg); err != nil {
		return nil, err
	}
	if !isValidVaultID(pkg.VaultID) {
		return nil, errors.New("invalid vault ID")
	}
	if !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return nil, errors.New("replayed or expired nonce")
	}
	if !verifySignature(pkg.SenderPubKey, pkg.CanonicalBytes(), pkg.Signature) {
		return nil, errors.New("invalid payout package signature")
	}

	s.identity.mu.RLock()
	vault, exists := s.identity.Vaults[pkg.VaultID]
	s.identity.mu.RUnlock()
	if !exists {
		return nil, errors.New("unknown vault")
	}
	if pkg.SenderPubKey != vault.MakerPubKey && pkg.SenderPubKey != vault.BettorPubKey {
		return nil, errors.New("unauthorized sender")
	}
	expected, err := s.resolveExpectedPayout(context.Background(), vault, pkg.Proof)
	if err != nil {
		return nil, err
	}
	if err := s.monero.VerifyMultisigOutputs(vault.WalletName, pkg.TxDataHex, expected); err != nil {
		return nil, fmt.Errorf("output verification failed: %w", err)
	}
	hashes, err := s.monero.SignAndSubmitMultisig(vault.WalletName, pkg.TxDataHex)
	if err != nil {
		return nil, err
	}
	s.identity.mu.Lock()
	vault.Status = "SETTLED"
	if len(hashes) > 0 {
		vault.PayoutTxID = hashes[0]
	}
	s.identity.mu.Unlock()
	_ = SaveIdentity(s.dataDir, s.identity, s.helper)

	return &DHTMessage{Type: "PAYOUT_ACK", Sender: s.dht.localAddr, Payload: strings.Join(hashes, ",")}, nil
}

func (s *SettlementEngine) handleFallbackSignRequest(msg DHTMessage) (*DHTMessage, error) {
	var pkg PayoutPackage
	if err := json.Unmarshal([]byte(msg.Payload), &pkg); err != nil {
		return nil, err
	}
	if !isValidVaultID(pkg.VaultID) || !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return nil, errors.New("invalid vault or nonce")
	}
	if !verifySignature(pkg.SenderPubKey, pkg.CanonicalBytes(), pkg.Signature) {
		return nil, errors.New("invalid signature")
	}
	s.identity.mu.RLock()
	vault, exists := s.identity.Vaults[pkg.VaultID]
	s.identity.mu.RUnlock()
	if !exists {
		return nil, errors.New("unknown vault")
	}
	height, err := s.monero.GetBlockHeight()
	if err != nil || pkg.Proof == nil || height < pkg.Proof.ResolvedBlockHeight+FallbackTimeoutBlocks {
		return nil, errors.New("fallback timeout has not elapsed")
	}
	expected, err := s.resolveExpectedPayout(context.Background(), vault, pkg.Proof)
	if err != nil {
		return nil, err
	}
	if err := s.monero.VerifyMultisigOutputs(vault.WalletName, pkg.TxDataHex, expected); err != nil {
		return nil, err
	}
	hashes, err := s.monero.SignAndSubmitMultisig(vault.WalletName, pkg.TxDataHex)
	if err != nil {
		return nil, err
	}
	s.identity.mu.Lock()
	vault.Status = "SETTLED"
	if len(hashes) > 0 {
		vault.PayoutTxID = hashes[0]
	}
	s.identity.mu.Unlock()
	return &DHTMessage{Type: "PAYOUT_ACK", Sender: s.dht.localAddr, Payload: strings.Join(hashes, ",")}, nil
}

func (s *SettlementEngine) handleRefundRequest(msg DHTMessage) (*DHTMessage, error) {
	var pkg PayoutPackage
	if err := json.Unmarshal([]byte(msg.Payload), &pkg); err != nil {
		return nil, err
	}
	if !isValidVaultID(pkg.VaultID) || !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return nil, errors.New("invalid vault or nonce")
	}
	if !verifySignature(pkg.SenderPubKey, pkg.CanonicalBytes(), pkg.Signature) {
		return nil, errors.New("invalid signature")
	}
	s.identity.mu.RLock()
	vault, exists := s.identity.Vaults[pkg.VaultID]
	s.identity.mu.RUnlock()
	if !exists {
		return nil, errors.New("unknown vault")
	}
	if time.Since(time.Unix(vault.CreatedAt, 0)) < FundingTimeoutHours*time.Hour {
		return nil, errors.New("funding timeout has not elapsed")
	}
	if vault.MakerFunded && vault.BettorFunded {
		return nil, errors.New("both parties funded; refund not permitted")
	}
	expected := make(map[string]uint64)
	if vault.MakerFunded && !vault.BettorFunded && vault.MakerWagerPiconero > EstimatedTxFeePiconero {
		expected[vault.MakerMoneroAddr] = vault.MakerWagerPiconero - EstimatedTxFeePiconero
	} else if vault.BettorFunded && !vault.MakerFunded && vault.BettorWagerPiconero > EstimatedTxFeePiconero {
		expected[vault.BettorMoneroAddr] = vault.BettorWagerPiconero - EstimatedTxFeePiconero
	} else {
		return nil, errors.New("no refundable deposit found")
	}
	if err := s.monero.VerifyMultisigOutputs(vault.WalletName, pkg.TxDataHex, expected); err != nil {
		return nil, err
	}
		hashes, err := s.monero.SignAndSubmitMultisig(vault.WalletName, pkg.TxDataHex)
	if err != nil {
		return nil, err
	}
	s.identity.mu.Lock()
	vault.Status = "REFUNDED"
	s.identity.mu.Unlock()
	return &DHTMessage{Type: "REFUND_ACK", Sender: s.dht.localAddr, Payload: strings.Join(hashes, ",")}, nil
}

func (s *SettlementEngine) StartWatchtower(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.runWatchtowerPass(ctx)
		}
	}
}

func (s *SettlementEngine) runWatchtowerPass(ctx context.Context) {
	s.identity.mu.RLock()
	vaults := make([]*MultisigVault, 0, len(s.identity.Vaults))
	for _, v := range s.identity.Vaults {
		vaults = append(vaults, v)
	}
	s.identity.mu.RUnlock()

	for _, v := range vaults {
		if v.Status == "FUNDING" && time.Since(time.Unix(v.CreatedAt, 0)) >= FundingTimeoutHours*time.Hour {
			if v.MakerFunded != v.BettorFunded {
				log.Printf("[Watchtower] Vault %s funding timeout reached; partial refund eligible.", v.VaultID)
			}
		}
	}
}

func (s *SettlementEngine) StopWatchtower() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

// ============================================================================
// PREDICTION CLIENT & OPTIONAL JSON-RPC API
// ============================================================================

type PredictionClient struct {
	identity   *PersistedIdentity
	helper     *CryptoHelper
	dataDir    string
	network    NetworkTransport
	dht        *KademliaDHT
	monero     *MoneroClient
	oracle     *OracleSystem
	settlement *SettlementEngine
}

func NewPredictionClient(id *PersistedIdentity, helper *CryptoHelper, dataDir string, net NetworkTransport, monero *MoneroClient) *PredictionClient {
	localAddr := "offline.local"
	if net != nil {
		localAddr = net.LocalAddress()
		id.mu.Lock()
		id.I2PAddress = localAddr
		id.mu.Unlock()
	}
	dht := NewKademliaDHT(localAddr, net)
	id.mu.RLock()
	peers := append([]string(nil), id.KnownPeers...)
	id.mu.RUnlock()
	for _, p := range peers {
		dht.AddPeer(p)
	}
	oracle := NewOracleSystem(dht, id)
	settlement := NewSettlementEngine(dht, monero, id, dataDir, helper)
	return &PredictionClient{
		identity:   id,
		helper:     helper,
		dataDir:    dataDir,
		network:    net,
		dht:        dht,
		monero:     monero,
		oracle:     oracle,
		settlement: settlement,
	}
}

func (c *PredictionClient) StartHTTPAPI(ctx context.Context, addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "i2p": c.dht.localAddr})
	})
	mux.HandleFunc("/markets", func(w http.ResponseWriter, r *http.Request) {
		raw := c.dht.GetValuesWithPrefix(r.Context(), "listing:")
		var mkts []Market
		for _, v := range raw {
			var m Market
			if json.Unmarshal([]byte(v), &m) == nil {
				mkts = append(mkts, m)
			}
		}
		_ = json.NewEncoder(w).Encode(mkts)
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("HTTP API error: %v", err)
		}
	}()
}

func (c *PredictionClient) Run(ctx context.Context, apiAddr string) {
	if c.network != nil {
		go func() {
			if err := c.network.StartListener(ctx, c.dht.HandleConnection); err != nil {
				log.Printf("I2P listener exited: %v", err)
			}
		}()
	} else {
		log.Println("Running in OFFLINE mode (I2P SAM unavailable).")
	}
	go c.settlement.StartWatchtower(ctx)
	if apiAddr != "" {
		c.StartHTTPAPI(ctx, apiAddr)
		log.Printf("Local JSON API listening on %s", apiAddr)
	}

	scanner := bufio.NewScanner(os.Stdin)
	for {
		if ctx.Err() != nil {
			return
		}
		fmt.Println("\n=== InternetZero Prediction Market ===")
		fmt.Printf("Min Bet: %s | Referee Deposit: %s\n",
			formatPiconeroToXMR(MinBetSizePiconero), formatPiconeroToXMR(MinOracleStakePiconero))
		fmt.Println("1. Post Market (Binary / Categorical / Scalar)")
		fmt.Println("2. Browse & Search Markets")
		fmt.Println("3. Announce as Referee / Oracle (0.50 XMR deposit)")
		fmt.Println("4. View Active Referees")
		fmt.Println("5. Vote / Resolve Market")
		fmt.Println("6. Submit Dispute Proof")
		fmt.Println("7. Export Settlement Receipt")
		fmt.Println("8. Export Encrypted Recovery Bundle")
		fmt.Println("9. Show Identity & Add Peer")
		fmt.Println("0. Exit")
		fmt.Print("Select: ")
		if !scanner.Scan() {
			return
		}
		switch strings.TrimSpace(scanner.Text()) {
		case "1":
			c.cliPostMarket(ctx, scanner)
		case "2":
			c.cliBrowseMarkets(ctx, scanner)
		case "3":
			c.cliAnnounceOracle(ctx, scanner)
		case "4":
			for _, o := range c.oracle.GetActiveOracles(ctx) {
				fmt.Printf("- %s | %s | Stake: %s\n", o.PubKey[:12], o.I2PAddress, formatPiconeroToXMR(o.StakeAmount))
			}
		case "5":
			c.cliVoteMarket(ctx, scanner)
		case "6":
			c.cliDisputeMarket(ctx, scanner)
		case "7":
			c.cliExportReceipt(ctx, scanner)
		case "8":
			fmt.Print("Export file path: ")
			scanner.Scan()
			p := strings.TrimSpace(scanner.Text())
			fmt.Print("Bundle password: ")
			scanner.Scan()
			pw := strings.TrimSpace(scanner.Text())
			if err := ExportRecoveryBundle(c.dataDir, p, pw, c.identity); err != nil {
				fmt.Printf("Export failed: %v\n", err)
			} else {
				fmt.Println("Recovery bundle exported.")
			}
		case "9":
			c.identity.mu.RLock()
			fmt.Printf("PubKey: %s\nI2P: %s\nPayout XMR: %s\n", c.identity.PubKeyHex, c.identity.I2PAddress, c.identity.MoneroPayoutAddr)
			c.identity.mu.RUnlock()
			fmt.Print("Add peer (.b32.i2p or blank): ")
			scanner.Scan()
			peer := strings.TrimSpace(scanner.Text())
			if isValidI2PAddress(peer) {
				c.dht.AddPeer(peer)
				c.identity.mu.Lock()
				c.identity.KnownPeers = append(c.identity.KnownPeers, peer)
				c.identity.mu.Unlock()
				_ = SaveIdentity(c.dataDir, c.identity, c.helper)
			}
		case "0":
			return
		}
	}
}

func (c *PredictionClient) cliPostMarket(ctx context.Context, scanner *bufio.Scanner) {
	fmt.Print("Question: ")
	scanner.Scan()
	q := strings.TrimSpace(scanner.Text())
	fmt.Print("Category: ")
	scanner.Scan()
	cat := strings.TrimSpace(scanner.Text())
	fmt.Print("Type (binary/categorical/scalar): ")
	scanner.Scan()
	mType := strings.ToLower(strings.TrimSpace(scanner.Text()))
	if mType == "" {
		mType = "binary"
	}
	outcomes := []string{"YES", "NO"}
	if mType == "categorical" {
		fmt.Print("Comma-separated outcomes: ")
		scanner.Scan()
		for _, o := range strings.Split(scanner.Text(), ",") {
			if t := strings.TrimSpace(o); t != "" {
				outcomes = append(outcomes, t)
			}
		}
	}
	fmt.Printf("Liquidity in XMR (min %s): ", formatPiconeroToXMR(MinBetSizePiconero))
	scanner.Scan()
	liq, err := parseXMRToPiconero(scanner.Text())
	if err != nil || liq < MinBetSizePiconero {
		fmt.Printf("Invalid liquidity: %v\n", err)
		return
	}
	nonce, _ := randomNonce()
	c.identity.mu.RLock()
	pub := c.identity.PubKeyHex
	priv := c.identity.PrivKeyHex
	i2p := c.identity.I2PAddress
	xmr := c.identity.MoneroPayoutAddr
	c.identity.mu.RUnlock()

	oracles := c.oracle.SelectOracles(ctx, nonce, DefaultOracleCount)
	var oPubs, oI2Ps []string
	for _, o := range oracles {
		oPubs = append(oPubs, o.PubKey)
		oI2Ps = append(oI2Ps, o.I2PAddress)
	}
	m := Market{
		MarketID:               sha256Hash([]byte(q + pub + nonce)),
		Question:               q,
		Category:               cat,
		MarketType:             mType,
		Outcomes:               outcomes,
		MakerPubKey:            pub,
		MakerI2P:               i2p,
		MakerMoneroAddr:        xmr,
		TotalLiquidityPiconero: liq,
		MinBetPiconero:         MinBetSizePiconero,
		OddsNumerator:          1,
		OddsDenominator:        1,
		SelectedOracles:        oPubs,
		OracleI2PAddrs:         oI2Ps,
		CreatedAt:              time.Now().Unix(),
		Status:                 "OPEN",
	}
	m.Signature, _ = signData(priv, m.CanonicalBytes())
	b, _ := json.Marshal(m)
	if err := c.dht.StoreSigned(ctx, "listing:"+m.MarketID, string(b), pub, priv); err != nil {
		fmt.Printf("Failed to publish market: %v\n", err)
		return
	}
	fmt.Printf("Market published: %s\n", m.MarketID)
}
func (c *PredictionClient) cliBrowseMarkets(ctx context.Context, scanner *bufio.Scanner) {
	fmt.Print("Filter by category or keyword (blank for all): ")
	scanner.Scan()
	q := strings.ToLower(strings.TrimSpace(scanner.Text()))
	raw := c.dht.GetValuesWithPrefix(ctx, "listing:")
	for _, v := range raw {
		var m Market
		if json.Unmarshal([]byte(v), &m) != nil {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(m.Question+" "+m.Category), q) {
			continue
		}
		fmt.Printf("[%s] %s | %s | %s | Liquidity: %s\n",
			m.Status, m.MarketID[:12], m.Category, m.Question, formatPiconeroToXMR(m.TotalLiquidityPiconero))
	}
}

func (c *PredictionClient) cliAnnounceOracle(ctx context.Context, scanner *bufio.Scanner) {
	fmt.Printf("Security deposit in XMR (min %s): ", formatPiconeroToXMR(MinOracleStakePiconero))
	scanner.Scan()
	amt, err := parseXMRToPiconero(scanner.Text())
	if err != nil {
		fmt.Printf("Invalid amount: %v\n", err)
		return
	}
	fmt.Print("Stake TxID: ")
	scanner.Scan()
	txid := strings.TrimSpace(scanner.Text())
	fmt.Print("Stake Proof (reserve/tx proof): ")
	scanner.Scan()
	proof := strings.TrimSpace(scanner.Text())
	if err := c.oracle.AnnounceAsOracle(ctx, amt, txid, proof); err != nil {
		fmt.Printf("Announcement failed: %v\n", err)
		return
	}
	fmt.Println("Announced as referee/oracle.")
}

func (c *PredictionClient) cliVoteMarket(ctx context.Context, scanner *bufio.Scanner) {
	fmt.Print("Market ID: ")
	scanner.Scan()
	mktID := strings.TrimSpace(scanner.Text())
	fmt.Print("Winning Outcome: ")
	scanner.Scan()
	outcome := strings.TrimSpace(scanner.Text())
	height, err := c.monero.GetBlockHeight()
	if err != nil {
		fmt.Printf("Failed to fetch block height: %v\n", err)
		return
	}
	c.identity.mu.RLock()
	pub := c.identity.PubKeyHex
	priv := c.identity.PrivKeyHex
	c.identity.mu.RUnlock()
	vote := OracleVote{
		MarketID:    mktID,
		OraclePub:   pub,
		Outcome:     outcome,
		BlockHeight: height,
		Timestamp:   time.Now().Unix(),
	}
	vote.Signature, _ = signData(priv, vote.CanonicalBytes())
	b, _ := json.Marshal(vote)
	if err := c.dht.StoreSigned(ctx, fmt.Sprintf("vote:%s:%s", mktID, pub), string(b), pub, priv); err != nil {
		fmt.Printf("Vote failed: %v\n", err)
		return
	}
	fmt.Println("Vote recorded in DHT.")
}

func (c *PredictionClient) cliDisputeMarket(ctx context.Context, scanner *bufio.Scanner) {
	fmt.Print("Market ID: ")
	scanner.Scan()
	mktID := strings.TrimSpace(scanner.Text())
	fmt.Print("Reason / Evidence URI: ")
	scanner.Scan()
	reason := strings.TrimSpace(scanner.Text())
	height, err := c.monero.GetBlockHeight()
	if err != nil {
		fmt.Printf("Block height error: %v\n", err)
		return
	}
	c.identity.mu.RLock()
	pub := c.identity.PubKeyHex
	priv := c.identity.PrivKeyHex
	c.identity.mu.RUnlock()
	dp := DisputeProof{
		MarketID:     mktID,
		Challenger:   pub,
		Reason:       reason,
		EvidenceHash: sha256Hash([]byte(reason)),
		BlockHeight:  height,
		Timestamp:    time.Now().Unix(),
	}
	dp.Signature, _ = signData(priv, dp.CanonicalBytes())
	b, _ := json.Marshal(dp)
	_ = c.dht.StoreSigned(ctx, fmt.Sprintf("dispute:%s:%s", mktID, pub), string(b), pub, priv)
	fmt.Println("Dispute submitted.")
}

func (c *PredictionClient) cliExportReceipt(ctx context.Context, scanner *bufio.Scanner) {
	fmt.Print("Vault ID: ")
	scanner.Scan()
	vid := strings.TrimSpace(scanner.Text())
	c.identity.mu.RLock()
	v, ok := c.identity.Vaults[vid]
	c.identity.mu.RUnlock()
	if !ok {
		fmt.Println("Vault not found.")
		return
	}
	rec := SettlementReceipt{
		VaultID:       v.VaultID,
		MarketID:      v.MarketID,
		MakerTxID:     v.MakerTxID,
		BettorTxID:    v.BettorTxID,
		PayoutTxID:    v.PayoutTxID,
		OracleAddress: v.OracleMoneroAddr,
		GeneratedAt:   time.Now().Unix(),
	}
	outPath := filepath.Join(c.dataDir, fmt.Sprintf("receipt_%s.json", vid))
	b, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(outPath, b, 0600); err != nil {
		fmt.Printf("Write failed: %v\n", err)
		return
	}
	fmt.Printf("Receipt saved to %s\n", outPath)
}

// ============================================================================
// SELF-TEST SUITE & MAIN
// ============================================================================

func runSelfTests() error {
	minBet, err := parseXMRToPiconero("0.000000000001")
	if err != nil || minBet != MinBetSizePiconero || minBet != 1 {
		return fmt.Errorf("min bet parsing failed: got %d, err=%v", minBet, err)
	}
	stake, err := parseXMRToPiconero("0.50")
	if err != nil || stake != MinOracleStakePiconero || stake != 500_000_000_000 {
		return fmt.Errorf("oracle stake parsing failed: got %d, err=%v", stake, err)
	}
	wAmt, oAmt, err := ComputePayoutSplit(1_000_000_000_000)
	if err != nil || wAmt+oAmt+EstimatedTxFeePiconero != 1_000_000_000_000 {
		return fmt.Errorf("payout split invariant failed: w=%d o=%d err=%v", wAmt, oAmt, err)
	}
	nt := NewNonceTracker()
	now := time.Now().Unix()
	if !nt.CheckAndMark("n1", now) || nt.CheckAndMark("n1", now) {
		return errors.New("nonce replay protection failed")
	}
	return nil
}

func main() {
	selfTest := flag.Bool("self-test", false, "Run built-in protocol self-tests and exit")
	apiAddr := flag.String("api-addr", "", "Optional local HTTP JSON API listen address (e.g. 127.0.0.1:8080)")
	flag.Parse()

	if *selfTest {
		if err := runSelfTests(); err != nil {
			log.Fatalf("Self-test failed: %v", err)
		}
		fmt.Println("All self-tests passed.")
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	scanner := bufio.NewScanner(os.Stdin)
	fmt.Print("Data directory [./pm_data]: ")
	scanner.Scan()
	dataDir := strings.TrimSpace(scanner.Text())
	if dataDir == "" {
		dataDir = "./pm_data"
	}

	fmt.Print("Identity password: ")
	scanner.Scan()
	password := strings.TrimSpace(scanner.Text())
	if password == "" {
		log.Fatal("Password cannot be empty")
	}

	identity, helper, err := LoadIdentity(dataDir, password)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Fatalf("Refusing to overwrite existing identity: %v", err)
		}
		fmt.Print("No identity found. Enter Monero payout address: ")
		scanner.Scan()
		payoutAddr := strings.TrimSpace(scanner.Text())
		identity, err = CreateNewIdentity(payoutAddr)
		if err != nil {
			log.Fatalf("Failed to create identity: %v", err)
		}
		helper, err = NewCryptoHelper(password, nil)
		if err != nil {
			log.Fatalf("CryptoHelper init failed: %v", err)
		}
		if err := SaveIdentity(dataDir, identity, helper); err != nil {
			log.Fatalf("Failed to save new identity: %v", err)
		}
	}

	samAddr := os.Getenv("I2P_SAM_ADDR")
	if samAddr == "" {
		samAddr = DefaultSAMAddr
	}
	var netTransport NetworkTransport
	i2pNet, err := NewI2PNetwork(samAddr, identity.I2PKeysBase64)
	if err != nil {
		log.Printf("Warning: I2P initialization failed (%v). Continuing in offline mode.", err)
	} else {
		identity.mu.Lock()
		identity.I2PKeysBase64 = i2pNet.ExportKeysBase64()
		identity.mu.Unlock()
		_ = SaveIdentity(dataDir, identity, helper)
		netTransport = i2pNet
	}

	if bootstrap := os.Getenv("I2P_BOOTSTRAP_PEERS"); bootstrap != "" {
		identity.mu.Lock()
		for _, p := range strings.Split(bootstrap, ",") {
			p = strings.TrimSpace(p)
			if isValidI2PAddress(p) {
				identity.KnownPeers = append(identity.KnownPeers, p)
			}
		}
		identity.mu.Unlock()
	}

	walletRPC := os.Getenv("XMR_WALLET_RPC")
	if walletRPC == "" {
		walletRPC = DefaultWalletRPCAddr
	}
	daemonRPC := os.Getenv("XMR_DAEMON_RPC")
	if daemonRPC == "" {
		daemonRPC = DefaultDaemonRPCAddr
	}
	monero, err := NewMoneroClient(walletRPC, daemonRPC, os.Getenv("XMR_RPC_USER"), os.Getenv("XMR_RPC_PASS"), os.Getenv("XMR_WALLET_PASS"))
	if err != nil {
		log.Fatalf("Monero client init failed: %v", err)
	}

	client := NewPredictionClient(identity, helper, dataDir, netTransport, monero)
	client.Run(ctx, *apiAddr)

	client.settlement.StopWatchtower()
	client.dht.Stop()
	if netTransport != nil {
		_ = netTransport.Close()
	}
	if err := SaveIdentity(dataDir, identity, helper); err != nil {
		log.Printf("Warning: failed to save identity on shutdown: %v", err)
	}
}

