go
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
	for i, existing
