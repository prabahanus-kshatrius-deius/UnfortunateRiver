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

	sam3 "github.com/go-i2p/go-sam-go"
	"github.com/go-i2p/i2pkeys"
	"github.com/icholy/digest"
	"gitlab.com/moneropay/go-monero/walletrpc"
	"golang.org/x/crypto/scrypt"
)

// =============================================================================
// 1. PROTOCOL CONSTANTS & CONFIGURATION
// =============================================================================

const (
	GenesisHash = "UnfortunateRiver-PredictionMarket-v2.0"

	// Economic & Fee Parameters
	OracleFeePercent            uint64 = 1
	MultisigThreshold           int    = 2
	MultisigTotalKeys           int    = 3
	PiconerosPerXMR             uint64 = 1_000_000_000_000
	DefaultMinBetPiconero       uint64 = 1
	MinBetSizePiconero          uint64 = 1
	MinOracleStakePiconero      uint64 = 500_000_000_000   // 0.50 XMR oracle security deposit
	ConfirmationAmountThreshold uint64 = 1_000_000_000_000 // 1.00 XMR
	EstimatedTxFeePiconero      uint64 = 100_000_000       // 0.0001 XMR
	MaxAcceptableFeePiconero    uint64 = 5_000_000_000     // 0.005 XMR

	// Consensus & Timing
	OracleQuorum          int           = 2
	DefaultOracleCount    int           = 3
	DisputeWindowBlocks   uint64        = 144 // ~4.8 hours at ~2 min/block
	FallbackTimeoutBlocks uint64        = 2160
	FundingTimeoutHours   time.Duration = 24 * time.Hour
	NonceReplayWindow     time.Duration = 15 * time.Minute
	MaxNonceEntries       int           = 50000
	MaxMessageBytes       int           = 1 << 20 // 1 MiB
	MaxConcurrentConns    int           = 64

	// Kademlia DHT
	KademliaBucketSize = 20
	KademliaAlpha      = 3
	NodeIDBits         = 160
	DHTRecordTTL       = 24 * time.Hour

	// Default Endpoints
	DefaultSAMAddr       = "127.0.0.1:7656"
	DefaultWalletRPCAddr = "http://127.0.0.1:18082/json_rpc"
	DefaultDaemonRPCAddr = "http://127.0.0.1:18081/json_rpc"
	MoneroRPCTimeout     = 30 * time.Second

	// P2P Message Types
	MSG_SETTLE_HAPPY      = "PAYOUT_HAPPY"
	MSG_FALLBACK_SIGN     = "PAYOUT_FALLBACK"
	MSG_REFUND_REQ        = "REFUND_REQUEST"
	MSG_VAULT_INIT        = "VAULT_INIT"
	MSG_VAULT_MSIG_ROUND  = "VAULT_MSIG_ROUND"
	MSG_VAULT_FUND_NOTIFY = "VAULT_FUND_NOTIFY"
)

var (
	// Supports both 52-char SHA256 and 56-char Ed25519 .b32.i2p addresses
	i2pB32Regex  = regexp.MustCompile(`^[a-z2-7]{52,56}\.b32\.i2p$`)
	vaultIDRegex = regexp.MustCompile(`^[a-fA-F0-9]{16,64}$`)
)

// =============================================================================
// 2. CRYPTOGRAPHY & IDENTITY PERSISTENCE
// =============================================================================

type CryptoHelper struct {
	key []byte
}

func NewCryptoHelperFromPassword(password string, salt []byte) (*CryptoHelper, error) {
	if len(salt) != 32 {
		return nil, errors.New("salt must be 32 bytes")
	}
	key, err := scrypt.Key([]byte(password), salt, 32768, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	return &CryptoHelper{key: key}, nil
}

func (c *CryptoHelper) Encrypt(plaintext []byte) ([]byte, error) {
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
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (c *CryptoHelper) Decrypt(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	nonce, data := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, data, nil)
}

type EncryptedEnvelope struct {
	Salt       string `json:"salt"`
	Ciphertext string `json:"ciphertext"`
}

type PersistedIdentity struct {
	mu               sync.RWMutex              `json:"-"`
	PubKeyHex        string                    `json:"pub_key_hex"`
	PrivKeyHex       string                    `json:"priv_key_hex"`
	I2PAddress       string                    `json:"i2p_address"`
	I2PKeysBase64    string                    `json:"i2p_keys_base64"`
	MoneroPayoutAddr string                    `json:"monero_payout_addr"`
	IsOracle         bool                      `json:"is_oracle"`
	OracleStake      uint64                    `json:"oracle_stake"`
	OracleStakeTxID  string                    `json:"oracle_stake_tx_id"`
	OracleStakeProof string                    `json:"oracle_stake_proof"`
	KnownPeers       []string                  `json:"known_peers"`
	ActiveMarkets    map[string]*Market        `json:"active_markets"`
	Vaults           map[string]*MultisigVault `json:"vaults"`
	OracleReputation map[string]*OracleRep     `json:"oracle_reputation"`
}

type RecoveryBundle struct {
	Version   string `json:"version"`
	CreatedAt int64  `json:"created_at"`
	Envelope  []byte `json:"envelope"`
}

func CreateNewIdentity(payoutAddr string) (*PersistedIdentity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &PersistedIdentity{
		PubKeyHex:        hex.EncodeToString(pub),
		PrivKeyHex:       hex.EncodeToString(priv),
		MoneroPayoutAddr: strings.TrimSpace(payoutAddr),
		KnownPeers:       []string{},
		ActiveMarkets:    make(map[string]*Market),
		Vaults:           make(map[string]*MultisigVault),
		OracleReputation: make(map[string]*OracleRep),
	}, nil
}

func SaveIdentity(dataDir string, id *PersistedIdentity, password string) error {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	helper, err := NewCryptoHelperFromPassword(password, salt)
	if err != nil {
		return err
	}

	id.mu.RLock()
	plain, err := json.MarshalIndent(id, "", "  ")
	id.mu.RUnlock()
	if err != nil {
		return err
	}

	ct, err := helper.Encrypt(plain)
	if err != nil {
		return err
	}
	env := EncryptedEnvelope{
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}

	path := filepath.Join(dataDir, "identity.enc")
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func LoadIdentity(dataDir, password string) (*PersistedIdentity, error) {
	path := filepath.Join(dataDir, "identity.enc")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env EncryptedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	helper, err := NewCryptoHelperFromPassword(password, salt)
	if err != nil {
		return nil, err
	}
	plain, err := helper.Decrypt(ct)
	if err != nil {
		return nil, err
	}
	var id PersistedIdentity
	if err := json.Unmarshal(plain, &id); err != nil {
		return nil, err
	}
	if id.ActiveMarkets == nil {
		id.ActiveMarkets = make(map[string]*Market)
	}
	if id.Vaults == nil {
		id.Vaults = make(map[string]*MultisigVault)
	}
	if id.OracleReputation == nil {
		id.OracleReputation = make(map[string]*OracleRep)
	}
	id.KnownPeers = deduplicateStrings(id.KnownPeers)
	return &id, nil
}

func ExportRecoveryBundle(exportPath, bundlePassword string, id *PersistedIdentity) error {
	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	helper, err := NewCryptoHelperFromPassword(bundlePassword, salt)
	if err != nil {
		return err
	}
	id.mu.RLock()
	plain, err := json.MarshalIndent(id, "", "  ")
	id.mu.RUnlock()
	if err != nil {
		return err
	}
	ct, err := helper.Encrypt(plain)
	if err != nil {
		return err
	}
	envBytes, err := json.Marshal(EncryptedEnvelope{
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	})
	if err != nil {
		return err
	}
	bundle := RecoveryBundle{
		Version:   GenesisHash,
		CreatedAt: time.Now().Unix(),
		Envelope:  envBytes,
	}
	out, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(exportPath, out, 0600)
}

func ImportRecoveryBundle(importPath, bundlePassword string) (*PersistedIdentity, error) {
	raw, err := os.ReadFile(importPath)
	if err != nil {
		return nil, err
	}
	var bundle RecoveryBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	var env EncryptedEnvelope
	if err := json.Unmarshal(bundle.Envelope, &env); err != nil {
		return nil, err
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	helper, err := NewCryptoHelperFromPassword(bundlePassword, salt)
	if err != nil {
		return nil, err
	}
	plain, err := helper.Decrypt(ct)
	if err != nil {
		return nil, err
	}
	var id PersistedIdentity
	if err := json.Unmarshal(plain, &id); err != nil {
		return nil, err
	}
	if id.ActiveMarkets == nil {
		id.ActiveMarkets = make(map[string]*Market)
	}
	if id.Vaults == nil {
		id.Vaults = make(map[string]*MultisigVault)
	}
	if id.OracleReputation == nil {
		id.OracleReputation = make(map[string]*OracleRep)
	}
	id.KnownPeers = deduplicateStrings(id.KnownPeers)
	return &id, nil
}

// =============================================================================
// 3. DOMAIN MODELS (CANONICAL SIGNING)
// =============================================================================

type OracleRep struct {
	PubKey        string `json:"pub_key"`
	AccurateVotes uint64 `json:"accurate_votes"`
	MissedRounds  uint64 `json:"missed_rounds"`
	Slashed       bool   `json:"slashed"`
}

type OraclePoolInfo struct {
	PubKey          string `json:"pub_key"`
	I2PAddress      string `json:"i2p_address"`
	MoneroAddr      string `json:"monero_addr"`
	StakeAmount     uint64 `json:"stake_amount"`
	StakeTxID       string `json:"stake_tx_id"`
	StakeProof      string `json:"stake_proof"`
	ReputationScore int64  `json:"reputation_score"`
	MarketsResolved uint64 `json:"markets_resolved"`
	SlashedCount    uint64 `json:"slashed_count"`
	Timestamp       int64  `json:"timestamp"`
	Signature       string `json:"signature"`
}

func (o *OraclePoolInfo) CanonicalBytes() []byte {
	payload := struct {
		Genesis     string `json:"genesis"`
		PubKey      string `json:"pub_key"`
		I2PAddress  string `json:"i2p_address"`
		MoneroAddr  string `json:"monero_addr"`
		StakeAmount uint64 `json:"stake_amount"`
		StakeTxID   string `json:"stake_tx_id"`
		StakeProof  string `json:"stake_proof"`
		Timestamp   int64  `json:"timestamp"`
	}{
		Genesis:     GenesisHash,
		PubKey:      o.PubKey,
		I2PAddress:  o.I2PAddress,
		MoneroAddr:  o.MoneroAddr,
		StakeAmount: o.StakeAmount,
		StakeTxID:   o.StakeTxID,
		StakeProof:  o.StakeProof,
		Timestamp:   o.Timestamp,
	}
	b, _ := json.Marshal(payload)
	return b
}

type Market struct {
	MarketID               string   `json:"market_id"`
	Question               string   `json:"question"`
	MarketType             string   `json:"market_type"` // "binary", "categorical", "scalar"
	Category               string   `json:"category"`
	Tags                   []string `json:"tags"`
	Outcomes               []string `json:"outcomes"`
	MakerChoice            string   `json:"maker_choice"` // Outcome backed by Maker in binary/categorical markets
	ScalarMin              float64  `json:"scalar_min"`
	ScalarMax              float64  `json:"scalar_max"`
	ScalarUnit             string   `json:"scalar_unit"`
	MakerPubKey            string   `json:"maker_pub_key"`
	MakerI2P               string   `json:"maker_i2p"`
	MakerMoneroAddr        string   `json:"maker_monero_addr"`
	TotalLiquidityPiconero uint64   `json:"total_liquidity_piconero"`
	MatchedLiquidity       uint64   `json:"matched_liquidity"`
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
	payload := struct {
		Genesis                string   `json:"genesis"`
		MarketID               string   `json:"market_id"`
		Question               string   `json:"question"`
		MarketType             string   `json:"market_type"`
		Category               string   `json:"category"`
		Tags                   []string `json:"tags"`
		Outcomes               []string `json:"outcomes"`
		MakerChoice            string   `json:"maker_choice"`
		ScalarMin              float64  `json:"scalar_min"`
		ScalarMax              float64  `json:"scalar_max"`
		ScalarUnit             string   `json:"scalar_unit"`
		MakerPubKey            string   `json:"maker_pub_key"`
		MakerI2P               string   `json:"maker_i2p"`
		MakerMoneroAddr        string   `json:"maker_monero_addr"`
		TotalLiquidityPiconero uint64   `json:"total_liquidity_piconero"`
		MinBetPiconero         uint64   `json:"min_bet_piconero"`
		OddsNumerator          uint64   `json:"odds_numerator"`
		OddsDenominator        uint64   `json:"odds_denominator"`
		CloseBlockHeight       uint64   `json:"close_block_height"`
		SelectedOracles        []string `json:"selected_oracles"`
		OracleI2PAddrs         []string `json:"oracle_i2p_addrs"`
		CreatedAt              int64    `json:"created_at"`
	}{
		Genesis:                GenesisHash,
		MarketID:               m.MarketID,
		Question:               m.Question,
		MarketType:             m.MarketType,
		Category:               m.Category,
		Tags:                   m.Tags,
		Outcomes:               m.Outcomes,
		MakerChoice:            m.MakerChoice,
		ScalarMin:              m.ScalarMin,
		ScalarMax:              m.ScalarMax,
		ScalarUnit:             m.ScalarUnit,
		MakerPubKey:            m.MakerPubKey,
		MakerI2P:               m.MakerI2P,
		MakerMoneroAddr:        m.MakerMoneroAddr,
		TotalLiquidityPiconero: m.TotalLiquidityPiconero,
		MinBetPiconero:         m.MinBetPiconero,
		OddsNumerator:          m.OddsNumerator,
		OddsDenominator:        m.OddsDenominator,
		CloseBlockHeight:       m.CloseBlockHeight,
		SelectedOracles:        m.SelectedOracles,
		OracleI2PAddrs:         m.OracleI2PAddrs,
		CreatedAt:              m.CreatedAt,
	}
	b, _ := json.Marshal(payload)
	return b
}

type MultisigVault struct {
	VaultID             string            `json:"vault_id"`
	MarketID            string            `json:"market_id"`
	WalletName          string            `json:"wallet_name"`
	VaultAddress        string            `json:"vault_address"`
	MakerPubKey         string            `json:"maker_pub_key"`
	MakerI2P            string            `json:"maker_i2p"`
	MakerMoneroAddr     string            `json:"maker_monero_addr"`
	MakerChoice         string            `json:"maker_choice"`
	MakerWagerPiconero  uint64            `json:"maker_wager_piconero"`
	BettorPubKey        string            `json:"bettor_pub_key"`
	BettorI2P           string            `json:"bettor_i2p"`
	BettorMoneroAddr    string            `json:"bettor_monero_addr"`
	BettorChoice        string            `json:"bettor_choice"`
	BettorWagerPiconero uint64            `json:"bettor_wager_piconero"`
	OraclePubKey        string            `json:"oracle_pub_key"`
	OracleI2P           string            `json:"oracle_i2p"`
	OracleMoneroAddr    string            `json:"oracle_monero_addr"`
	MakerFunded         bool              `json:"maker_funded"`
	MakerFundingTxID    string            `json:"maker_funding_tx_id"`
	MakerFundingTxKey   string            `json:"maker_funding_tx_key"`
	BettorFunded        bool              `json:"bettor_funded"`
	BettorFundingTxID   string            `json:"bettor_funding_tx_id"`
	BettorFundingTxKey  string            `json:"bettor_funding_tx_key"`
	MultisigReady       bool              `json:"multisig_ready"`
	MultisigRound       int               `json:"multisig_round"`
	LocalPrepareInfo    string            `json:"local_prepare_info"`
	PeerRoundInfos      map[string]string `json:"peer_round_infos"`
	CreatedAt           int64             `json:"created_at"`
	FundingDeadline     int64             `json:"funding_deadline"`
	Status              string            `json:"status"` // "INIT", "KEY_EXCHANGE", "FUNDING", "FUNDED", "DISPUTED", "SETTLED", "REFUNDED"
	PayoutTxID          string            `json:"payout_tx_id"`
}

type OracleVote struct {
	MarketID    string  `json:"market_id"`
	OraclePub   string  `json:"oracle_pub"`
	Outcome     string  `json:"outcome"`
	ScalarValue float64 `json:"scalar_value"`
	BlockHeight uint64  `json:"block_height"`
	Timestamp   int64   `json:"timestamp"`
	Signature   string  `json:"signature"`
}

func (v *OracleVote) CanonicalBytes() []byte {
	payload := struct {
		Genesis     string  `json:"genesis"`
		MarketID    string  `json:"market_id"`
		OraclePub   string  `json:"oracle_pub"`
		Outcome     string  `json:"outcome"`
		ScalarValue float64 `json:"scalar_value"`
		BlockHeight uint64  `json:"block_height"`
		Timestamp   int64   `json:"timestamp"`
	}{
		Genesis:     GenesisHash,
		MarketID:    v.MarketID,
		OraclePub:   v.OraclePub,
		Outcome:     v.Outcome,
		ScalarValue: v.ScalarValue,
		BlockHeight: v.BlockHeight,
		Timestamp:   v.Timestamp,
	}
	b, _ := json.Marshal(payload)
	return b
}

type ResolutionProof struct {
	MarketID        string       `json:"market_id"`
	WinningOutcome  string       `json:"winning_outcome"`
	ScalarResult    float64      `json:"scalar_result"`
	ResolvedAtBlock uint64       `json:"resolved_at_block"`
	DisputeDeadline uint64       `json:"dispute_deadline"`
	Votes           []OracleVote `json:"votes"`
}

type DisputeProof struct {
	MarketID      string `json:"market_id"`
	ChallengerPub string `json:"challenger_pub"`
	Reason        string `json:"reason"`
	Evidence      string `json:"evidence"`
	BlockHeight   uint64 `json:"block_height"`
	Timestamp     int64  `json:"timestamp"`
	Signature     string `json:"signature"`
}

func (d *DisputeProof) CanonicalBytes() []byte {
	payload := struct {
		Genesis       string `json:"genesis"`
		MarketID      string `json:"market_id"`
		ChallengerPub string `json:"challenger_pub"`
		Reason        string `json:"reason"`
		Evidence      string `json:"evidence"`
		BlockHeight   uint64 `json:"block_height"`
		Timestamp     int64  `json:"timestamp"`
	}{
		Genesis:       GenesisHash,
		MarketID:      d.MarketID,
		ChallengerPub: d.ChallengerPub,
		Reason:        d.Reason,
		Evidence:      d.Evidence,
		BlockHeight:   d.BlockHeight,
		Timestamp:     d.Timestamp,
	}
	b, _ := json.Marshal(payload)
	return b
}

type PayoutPackage struct {
	VaultID      string           `json:"vault_id"`
	MarketID     string           `json:"market_id"`
	MultisigTx   string           `json:"multisig_tx"`
	Proof        *ResolutionProof `json:"proof,omitempty"`
	SenderPubKey string           `
