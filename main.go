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
		SenderPubKey string           `json:"sender_pub_key"`
	Nonce        string           `json:"nonce"`
	Timestamp    int64            `json:"timestamp"`
	Signature    string           `json:"signature"`
}

func (p *PayoutPackage) CanonicalBytes() []byte {
	payload := struct {
		Genesis      string `json:"genesis"`
		VaultID      string `json:"vault_id"`
		MarketID     string `json:"market_id"`
		MultisigTx   string `json:"multisig_tx"`
		SenderPubKey string `json:"sender_pub_key"`
		Nonce        string `json:"nonce"`
		Timestamp    int64  `json:"timestamp"`
	}{
		Genesis:      GenesisHash,
		VaultID:      p.VaultID,
		MarketID:     p.MarketID,
		MultisigTx:   p.MultisigTx,
		SenderPubKey: p.SenderPubKey,
		Nonce:        p.Nonce,
		Timestamp:    p.Timestamp,
	}
	b, _ := json.Marshal(payload)
	return b
}

type VaultInitPackage struct {
	Vault     MultisigVault `json:"vault"`
	Nonce     string        `json:"nonce"`
	Timestamp int64         `json:"timestamp"`
	Signature string        `json:"signature"`
}

func (v *VaultInitPackage) CanonicalBytes() []byte {
	payload := struct {
		Genesis   string `json:"genesis"`
		VaultID   string `json:"vault_id"`
		MarketID  string `json:"market_id"`
		MakerPub  string `json:"maker_pub"`
		BettorPub string `json:"bettor_pub"`
		OraclePub string `json:"oracle_pub"`
		Nonce     string `json:"nonce"`
		Timestamp int64  `json:"timestamp"`
	}{
		Genesis:   GenesisHash,
		VaultID:   v.Vault.VaultID,
		MarketID:  v.Vault.MarketID,
		MakerPub:  v.Vault.MakerPubKey,
		BettorPub: v.Vault.BettorPubKey,
		OraclePub: v.Vault.OraclePubKey,
		Nonce:     v.Nonce,
		Timestamp: v.Timestamp,
	}
	b, _ := json.Marshal(payload)
	return b
}

type VaultMultisigMsg struct {
	VaultID      string `json:"vault_id"`
	Round        int    `json:"round"`
	SenderPubKey string `json:"sender_pub_key"`
	Info         string `json:"info"`
	VaultAddress string `json:"vault_address,omitempty"`
	Nonce        string `json:"nonce"`
	Timestamp    int64  `json:"timestamp"`
	Signature    string `json:"signature"`
}

func (m *VaultMultisigMsg) CanonicalBytes() []byte {
	payload := struct {
		Genesis      string `json:"genesis"`
		VaultID      string `json:"vault_id"`
		Round        int    `json:"round"`
		SenderPubKey string `json:"sender_pub_key"`
		Info         string `json:"info"`
		VaultAddress string `json:"vault_address,omitempty"`
		Nonce        string `json:"nonce"`
		Timestamp    int64  `json:"timestamp"`
	}{
		Genesis:      GenesisHash,
		VaultID:      m.VaultID,
		Round:        m.Round,
		SenderPubKey: m.SenderPubKey,
		Info:         m.Info,
		VaultAddress: m.VaultAddress,
		Nonce:        m.Nonce,
		Timestamp:    m.Timestamp,
	}
	b, _ := json.Marshal(payload)
	return b
}

type VaultFundingNotify struct {
	VaultID      string `json:"vault_id"`
	SenderPubKey string `json:"sender_pub_key"`
	TxID         string `json:"tx_id"`
	TxKey        string `json:"tx_key"`
	Nonce        string `json:"nonce"`
	Timestamp    int64  `json:"timestamp"`
	Signature    string `json:"signature"`
}

func (n *VaultFundingNotify) CanonicalBytes() []byte {
	payload := struct {
		Genesis      string `json:"genesis"`
		VaultID      string `json:"vault_id"`
		SenderPubKey string `json:"sender_pub_key"`
		TxID         string `json:"tx_id"`
		TxKey        string `json:"tx_key"`
		Nonce        string `json:"nonce"`
		Timestamp    int64  `json:"timestamp"`
	}{
		Genesis:      GenesisHash,
		VaultID:      n.VaultID,
		SenderPubKey: n.SenderPubKey,
		TxID:         n.TxID,
		TxKey:        n.TxKey,
		Nonce:        n.Nonce,
		Timestamp:    n.Timestamp,
	}
	b, _ := json.Marshal(payload)
	return b
}

type SettlementReceipt struct {
	VaultID    string `json:"vault_id"`
	MarketID   string `json:"market_id"`
	PayoutTxID string `json:"payout_tx_id"`
	Status     string `json:"status"`
	SettledAt  int64  `json:"settled_at"`
}

// =============================================================================
// 4. UTILITY, PARSING, NONCE & SIGNATURE HELPERS
// =============================================================================

func sha256Hash(data string) string {
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}

func sha256HashToID(data string) [20]byte {
	h := sha256.Sum256([]byte(data))
	var id [20]byte
	copy(id[:], h[:20])
	return id
}

func randomNonce() string {
	b := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, b)
	return hex.EncodeToString(b)
}

func shortID(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func deduplicateStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	return out
}

func isValidI2PAddress(addr string) bool {
	return i2pB32Regex.MatchString(strings.ToLower(strings.TrimSpace(addr)))
}

func isValidVaultID(id string) bool {
	return vaultIDRegex.MatchString(id)
}

func parseXMRToPiconero(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, errors.New("invalid XMR amount")
	}
	rat, ok := new(big.Rat).SetString(s)
	if !ok {
		return 0, fmt.Errorf("cannot parse XMR amount %q", s)
	}
	scale := new(big.Rat).SetInt64(int64(PiconerosPerXMR))
	scaled := new(big.Rat).Mul(rat, scale)
	if !scaled.IsInt() {
		return 0, errors.New("XMR amount exceeds 12 decimal places")
	}
	num := scaled.Num()
	if !num.IsUint64() {
		return 0, errors.New("XMR amount overflows uint64")
	}
	return num.Uint64(), nil
}

func FormatXMR(piconero uint64) string {
	whole := piconero / PiconerosPerXMR
	frac := piconero % PiconerosPerXMR
	return fmt.Sprintf("%d.%012d XMR", whole, frac)
}

func signData(privHex string, msg []byte) (string, error) {
	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		return "", err
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return "", errors.New("invalid ed25519 private key length")
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), msg)
	return hex.EncodeToString(sig), nil
}

func verifySignature(pubHex string, msg []byte, sigHex string) bool {
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes)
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
	now := time.Now()
	msgTime := time.Unix(ts, 0)
	if now.Sub(msgTime) > NonceReplayWindow || msgTime.Sub(now) > 5*time.Minute {
		return false
	}
	nt.mu.Lock()
	defer nt.mu.Unlock()

	if _, exists := nt.seen[nonce]; exists {
		return false
	}

	// Deterministic eviction: prune expired entries first, then oldest entries by timestamp
	if len(nt.seen) >= MaxNonceEntries {
		for k, t := range nt.seen {
			if now.Sub(t) > NonceReplayWindow {
				delete(nt.seen, k)
			}
		}
		if len(nt.seen) >= MaxNonceEntries {
			type kv struct {
				k string
				t time.Time
			}
			entries := make([]kv, 0, len(nt.seen))
			for k, t := range nt.seen {
				entries = append(entries, kv{k: k, t: t})
			}
			sort.Slice(entries, func(i, j int) bool {
				return entries[i].t.Before(entries[j].t)
			})
			evictCount := len(entries) / 4
			if evictCount < 1 {
				evictCount = 1
			}
			for i := 0; i < evictCount; i++ {
				delete(nt.seen, entries[i].k)
			}
		}
	}

	nt.seen[nonce] = now
	return true
}

// =============================================================================
// 5. SIGNED DHT RECORD & KADEMLIA DHT
// =============================================================================

type DHTRecord struct {
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	OwnerPub  string    `json:"owner_pub"`
	Version   int64     `json:"version"`
	ExpiresAt time.Time `json:"expires_at"`
	Signature string    `json:"signature"`
}

func (r *DHTRecord) CanonicalBytes() []byte {
	payload := struct {
		Genesis   string `json:"genesis"`
		Key       string `json:"key"`
		Value     string `json:"value"`
		OwnerPub  string `json:"owner_pub"`
		Version   int64  `json:"version"`
		ExpiresAt int64  `json:"expires_at"`
	}{
		Genesis:   GenesisHash,
		Key:       r.Key,
		Value:     r.Value,
		OwnerPub:  r.OwnerPub,
		Version:   r.Version,
		ExpiresAt: r.ExpiresAt.Unix(),
	}
	b, _ := json.Marshal(payload)
	return b
}

func (r *DHTRecord) IsValid() bool {
	if r.Key == "" || r.OwnerPub == "" || time.Now().After(r.ExpiresAt) {
		return false
	}
	return verifySignature(r.OwnerPub, r.CanonicalBytes(), r.Signature)
}

type PeerInfo struct {
	ID         [20]byte `json:"id"`
	I2PAddress string   `json:"i2p_address"`
	LastSeen   int64    `json:"last_seen"`
}

type KBucket struct {
	mu    sync.Mutex
	peers []PeerInfo
}

func (b *KBucket) Add(peer PeerInfo) {
	if !isValidI2PAddress(peer.I2PAddress) {
		return
	}
	if peer.ID != sha256HashToID(peer.I2PAddress) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	for i, p := range b.peers {
		if p.I2PAddress == peer.I2PAddress {
			b.peers = append(b.peers[:i], b.peers[i+1:]...)
			b.peers = append(b.peers, peer)
			return
		}
	}
	if len(b.peers) < KademliaBucketSize {
		b.peers = append(b.peers, peer)
	} else {
		b.peers = append(b.peers[1:], peer)
	}
}

func (b *KBucket) Peers() []PeerInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]PeerInfo, len(b.peers))
	copy(out, b.peers)
	return out
}

type SessionData struct {
	mu      sync.RWMutex
	records map[string]DHTRecord
}

func NewSessionData() *SessionData {
	return &SessionData{records: make(map[string]DHTRecord)}
}

func (s *SessionData) StoreRecord(rec DHTRecord) error {
	if !rec.IsValid() {
		return errors.New("invalid or expired DHT record")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if existing, ok := s.records[rec.Key]; ok {
		// Allow overwriting expired records even if OwnerPub differs
		if !now.After(existing.ExpiresAt) {
			if existing.OwnerPub != rec.OwnerPub {
				return errors.New("record owned by another key")
			}
			if rec.Version <= existing.Version {
				return errors.New("stale record version")
			}
		}
	}
	s.records[rec.Key] = rec

	// Periodically prune expired records
	if len(s.records) > 1000 {
		for k, v := range s.records {
			if now.After(v.ExpiresAt) {
				delete(s.records, k)
			}
		}
	}
	return nil
}

func (s *SessionData) GetRecord(key string) (DHTRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[key]
	if !ok || time.Now().After(rec.ExpiresAt) {
		return DHTRecord{}, false
	}
	return rec, true
}

func (s *SessionData) GetWithPrefix(prefix string) []DHTRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	var out []DHTRecord
	for k, rec := range s.records {
		if strings.HasPrefix(k, prefix) && !now.After(rec.ExpiresAt) {
			out = append(out, rec)
		}
	}
	return out
}

type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
	limit   int
	window  time.Duration
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		buckets: make(map[string][]time.Time),
		limit:   limit,
		window:  window,
	}
}

func (rl *RateLimiter) Allow(peer string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-rl.window)
	hist := rl.buckets[peer]
	var valid []time.Time
	for _, t := range hist {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	if len(valid) >= rl.limit {
		rl.buckets[peer] = valid
		return false
	}
	rl.buckets[peer] = append(valid, now)
	return true
}

type NetworkTransport interface {
	MyAddress() string
	DialPeer(ctx context.Context, addr string) (net.Conn, error)
	StartListener(ctx context.Context, handler func(net.Conn)) error
	Close() error
}

type DHTMessage struct {
	Type   string      `json:"type"`
	Sender PeerInfo    `json:"sender"`
	Target string      `json:"target,omitempty"`
	Record *DHTRecord  `json:"record,omitempty"`
	Peers  []PeerInfo  `json:"peers,omitempty"`
	Recs   []DHTRecord `json:"recs,omitempty"`
	Custom string      `json:"custom,omitempty"`
}

type KademliaDHT struct {
	selfID    [20]byte
	selfAddr  string
	pubKeyHex string
	privHex   string
	transport NetworkTransport
	buckets   [NodeIDBits]KBucket
	session   *SessionData
	limiter   *RateLimiter
	mu        sync.RWMutex
	handlers  map[string]func(PeerInfo, string) string
}

func NewKademliaDHT(pubHex, privHex string, transport NetworkTransport) *KademliaDHT {
	addr := ""
	if transport != nil {
		addr = transport.MyAddress()
	}
	return &KademliaDHT{
		selfID:    sha256HashToID(addr),
		selfAddr:  addr,
		pubKeyHex: pubHex,
		privHex:   privHex,
		transport: transport,
		session:   NewSessionData(),
		limiter:   NewRateLimiter(120, time.Minute),
		handlers:  make(map[string]func(PeerInfo, string) string),
	}
}

func (d *KademliaDHT) RegisterHandler(msgType string, fn func(PeerInfo, string) string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handlers[msgType] = fn
}

func (d *KademliaDHT) bucketIndex(id [20]byte) int {
	for i := 0; i < 20; i++ {
		xor := d.selfID[i] ^ id[i]
		if xor != 0 {
			for bit := 7; bit >= 0; bit-- {
				if (xor & (1 << uint(bit))) != 0 {
					return i*8 + (7 - bit)
				}
			}
		}
	}
	return NodeIDBits - 1
}

func (d *KademliaDHT) AddPeer(peer PeerInfo) {
	if peer.I2PAddress == "" || peer.I2PAddress == d.selfAddr {
		return
	}
	idx := d.bucketIndex(peer.ID)
	d.buckets[idx].Add(peer)
}

func (d *KademliaDHT) AllPeers() []PeerInfo {
	var all []PeerInfo
	for i := range d.buckets {
		all = append(all, d.buckets[i].Peers()...)
	}
	return all
}

func (d *KademliaDHT) Bootstrap(ctx context.Context, peerAddrs []string) {
	for _, addr := range deduplicateStrings(peerAddrs) {
		if !isValidI2PAddress(addr) || addr == d.selfAddr {
			continue
		}
		peer := PeerInfo{
			ID:         sha256HashToID(addr),
			I2PAddress: addr,
			LastSeen:   time.Now().Unix(),
		}
		d.AddPeer(peer)
		_, _ = d.SendDirect(ctx, addr, DHTMessage{
			Type:   "PING",
			Sender: PeerInfo{ID: d.selfID, I2PAddress: d.selfAddr, LastSeen: time.Now().Unix()},
		})
	}
}

func (d *KademliaDHT) SendDirect(ctx context.Context, addr string, msg DHTMessage) (*DHTMessage, error) {
	if d.transport == nil {
		return nil, errors.New("offline mode: no I2P transport")
	}
	conn, err := d.transport.DialPeer(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	raw, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxMessageBytes {
		return nil, errors.New("message exceeds MaxMessageBytes")
	}
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		return nil, err
	}

	reader := bufio.NewReader(io.LimitReader(conn, int64(MaxMessageBytes)))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, nil
	}
	var resp DHTMessage
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (d *KademliaDHT) iterativeLookup(ctx context.Context, targetID [20]byte) []PeerInfo {
	shortlist := d.AllPeers()
	seen := make(map[string]bool)
	var unique []PeerInfo
	for _, p := range shortlist {
		if !seen[p.I2PAddress] {
			seen[p.I2PAddress] = true
			unique = append(unique, p)
		}
	}
	shortlist = unique

	for round := 0; round < 3; round++ {
		if len(shortlist) == 0 {
			break
		}
		limit := KademliaAlpha
		if len(shortlist) < limit {
			limit = len(shortlist)
		}
		for i := 0; i < limit; i++ {
			p := shortlist[i]
			resp, err := d.SendDirect(ctx, p.I2PAddress, DHTMessage{
				Type:   "FIND_NODE",
				Sender: PeerInfo{ID: d.selfID, I2PAddress: d.selfAddr, LastSeen: time.Now().Unix()},
				Target: hex.EncodeToString(targetID[:]),
			})
			if err == nil && resp != nil {
				for _, np := range resp.Peers {
					if !seen[np.I2PAddress] && isValidI2PAddress(np.I2PAddress) {
						seen[np.I2PAddress] = true
						d.AddPeer(np)
						shortlist = append(shortlist, np)
					}
				}
			}
		}
	}
	return shortlist
}

func (d *KademliaDHT) StoreSigned(ctx context.Context, key, value string) error {
	rec := DHTRecord{
		Key:       key,
		Value:     value,
		OwnerPub:  d.pubKeyHex,
		Version:   time.Now().UnixNano(),
		ExpiresAt: time.Now().Add(DHTRecordTTL),
	}
	sig, err := signData(d.privHex, rec.CanonicalBytes())
	if err != nil {
		return err
	}
	rec.Signature = sig
	if err := d.session.StoreRecord(rec); err != nil {
		return err
	}

	peers := d.iterativeLookup(ctx, sha256HashToID(key))
	if len(peers) > 6 {
		peers = peers[:6]
	}
	for _, p := range peers {
		_, _ = d.SendDirect(ctx, p.I2PAddress, DHTMessage{
			Type:   "STORE",
			Sender: PeerInfo{ID: d.selfID, I2PAddress: d.selfAddr, LastSeen: time.Now().Unix()},
			Record: &rec,
		})
	}
	return nil
}

func (d *KademliaDHT) GetValue(ctx context.Context, key string) (string, bool) {
	best, hasLocal := d.session.GetRecord(key)
	peers := d.iterativeLookup(ctx, sha256HashToID(key))
	if len(peers) > 6 {
		peers = peers[:6]
	}
	for _, p := range peers {
		resp, err := d.SendDirect(ctx, p.I2PAddress, DHTMessage{
			Type:   "GET",
			Sender: PeerInfo{ID: d.selfID, I2PAddress: d.selfAddr, LastSeen: time.Now().Unix()},
			Target: key,
		})
		if err == nil && resp != nil && resp.Record != nil && resp.Record.IsValid() {
			if !hasLocal || resp.Record.Version > best.Version {
				best = *resp.Record
				hasLocal = true
				_ = d.session.StoreRecord(best)
			}
		}
	}
	if !hasLocal {
		return "", false
	}
	return best.Value, true
}

func (d *KademliaDHT) GetValuesWithPrefix(ctx context.Context, prefix string) []string {
	merged := make(map[string]DHTRecord)
	for _, r := range d.session.GetWithPrefix(prefix) {
		merged[r.Key] = r
	}
	peers := d.AllPeers()
	if len(peers) > 6 {
		peers = peers[:6]
	}
	for _, p := range peers {
		resp, err := d.SendDirect(ctx, p.I2PAddress, DHTMessage{
			Type:   "GET_PREFIX",
			Sender: PeerInfo{ID: d.selfID, I2PAddress: d.selfAddr, LastSeen: time.Now().Unix()},
			Target: prefix,
		})
		if err == nil && resp != nil {
			for _, r := range resp.Recs {
				if r.IsValid() {
					if cur, ok := merged[r.Key]; !ok || r.Version > cur.Version {
						merged[r.Key] = r
						_ = d.session.StoreRecord(r)
					}
				}
			}
		}
	}
	var vals []string
	for _, r := range merged {
		vals = append(vals, r.Value)
	}
	return vals
}

func (d *KademliaDHT) HandleConnection(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	reader := bufio.NewReader(io.LimitReader(conn, int64(MaxMessageBytes)))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return
	}
	var msg DHTMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		return
	}
	peerKey := msg.Sender.I2PAddress
	if peerKey == "" {
		peerKey = conn.RemoteAddr().String()
	}
	if !d.limiter.Allow(peerKey) {
		return
	}
	// Only add sender to routing table if ID matches sha256HashToID(I2PAddress)
	if isValidI2PAddress(msg.Sender.I2PAddress) && msg.Sender.ID == sha256HashToID(msg.Sender.I2PAddress) {
		d.AddPeer(msg.Sender)
	}

	var resp DHTMessage
	resp.Sender = PeerInfo{ID: d.selfID, I2PAddress: d.selfAddr, LastSeen: time.Now().Unix()}
	switch msg.Type {
	case "PING":
		resp.Type = "PONG"
	case "FIND_NODE":
		resp.Type = "NODES"
		resp.Peers = d.AllPeers()
	case "STORE":
		resp.Type = "STORE_ACK"
		if msg.Record != nil {
			_ = d.session.StoreRecord(*msg.Record)
		}
	case "GET":
		resp.Type = "VALUE"
		if rec, ok := d.session.GetRecord(msg.Target); ok {
			resp.Record = &rec
		}
	case "GET_PREFIX":
		resp.Type = "VALUES"
		resp.Recs = d.session.GetWithPrefix(msg.Target)
	default:
		d.mu.RLock()
		h, ok := d.handlers[msg.Type]
		d.mu.RUnlock()
		if ok {
			resp.Type = msg.Type + "_ACK"
			resp.Custom = h(msg.Sender, msg.Custom)
		} else {
			resp.Type = "ERROR"
		}
	}
	raw, _ := json.Marshal(resp)
	_, _ = conn.Write(append(raw, '\n'))
}

// =============================================================================
// 6. I2P NETWORK TRANSPORT (go-sam-go)
// =============================================================================

type I2PNetwork struct {
	sam      *sam3.SAM
	keys     i2pkeys.I2PKeys
	session  *sam3.StreamSession
	listener *sam3.StreamListener
	myAddr   string
}

func NewI2PNetwork(samAddr, persistedKeysB64 string) (*I2PNetwork, error) {
	sam, err := sam3.NewSAM(samAddr)
	if err != nil {
		return nil, fmt.Errorf("SAM connect failed: %w", err)
	}

	var keys i2pkeys.I2PKeys
	if strings.TrimSpace(persistedKeysB64) != "" {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(persistedKeysB64))
		if err != nil {
			sam.Close()
			return nil, fmt.Errorf("decode persisted I2P keys: %w", err)
		}
		keys, err = i2pkeys.LoadKeysIncompat(bytes.NewReader(raw))
		if err != nil {
			sam.Close()
			return nil, fmt.Errorf("parse persisted I2P keys: %w", err)
		}
	} else {
		keys, err = sam.NewKeys()
		if err != nil {
			sam.Close()
			return nil, fmt.Errorf("generate I2P keys: %w", err)
		}
	}

	tunnelName := fmt.Sprintf("ur-%d", time.Now().UnixNano()%100000)
	session, err := sam.NewStreamSession(tunnelName, keys, sam3.Options_Medium)
	if err != nil {
		sam.Close()
		return nil, fmt.Errorf("SAM stream session failed: %w", err)
	}

	return &I2PNetwork{
		sam:     sam,
		keys:    keys,
		session: session,
		myAddr:  keys.Addr().Base32(),
	}, nil
}

func (n *I2PNetwork) MyAddress() string {
	return n.myAddr
}

func (n *I2PNetwork) ExportKeysBase64() (string, error) {
	var buf bytes.Buffer
	if err := i2pkeys.StoreKeysIncompat(n.keys, &buf); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

func (n *I2PNetwork) DialPeer(ctx context.Context, b32Addr string) (net.Conn, error) {
	type dialResult struct {
		conn net.Conn
		err  error
	}
	ch := make(chan dialResult, 1)
	go func() {
		dest, err := n.sam.Lookup(b32Addr)
		if err != nil {
			ch <- dialResult{err: err}
			return
		}
		conn, err := n.session.DialI2P(dest)
		ch <- dialResult{conn: conn, err: err}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		return res.conn, res.err
	}
}

func (n *I2PNetwork) StartListener(ctx context.Context, handler func(net.Conn)) error {
	ln, err := n.session.Listen()
	if err != nil {
		return err
	}
	n.listener = ln
	sem := make(chan struct{}, MaxConcurrentConns)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	backoff := 100 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			time.Sleep(backoff)
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 100 * time.Millisecond
		sem <- struct{}{}
		go func(c net.Conn) {
			defer func() { <-sem }()
			handler(c)
		}(conn)
	}
}

func (n *I2PNetwork) Close() error {
	if n.listener != nil {
		_ = n.listener.Close()
	}
	if n.session != nil {
		_ = n.session.Close()
	}
	if n.sam != nil {
		return n.sam.Close()
	}
	return nil
}

// =============================================================================
// 7. MONERO PER-VAULT 2-OF-3 MULTISIG CLIENT
// =============================================================================

type MoneroClient struct {
	mu           sync.Mutex
	walletRPC    *walletrpc.Client
	daemonClient *http.Client
	daemonURL    string
	walletPass   string
}

func NewMoneroClient(walletURL, daemonURL, rpcUser, rpcPass, walletPass string) *MoneroClient {
	walletHTTP := &http.Client{Timeout: MoneroRPCTimeout}
	if rpcUser != "" || rpcPass != "" {
		walletHTTP.Transport = &digest.Transport{
			Username: rpcUser,
			Password: rpcPass,
		}
	}
	daemonHTTP := &http.Client{Timeout: MoneroRPCTimeout}
	return &MoneroClient{
		walletRPC: walletrpc.New(walletrpc.Config{
			Address: walletURL,
			Client:  walletHTTP,
		}),
		daemonClient: daemonHTTP,
		daemonURL:    daemonURL,
		walletPass:   walletPass,
	}
}

func (m *MoneroClient) GetBlockHeight(ctx context.Context) (uint64, error) {
	reqBody := []byte(`{"jsonrpc":"2.0","id":"0","method":"get_info"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.daemonURL, bytes.NewReader(reqBody))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.daemonClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	var parsed struct {
		Result struct {
			Height uint64 `json:"height"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return 0, err
	}
	if parsed.Error != nil {
		return 0, errors.New(parsed.Error.Message)
	}
	return parsed.Result.Height, nil
}

func (m *MoneroClient) withVaultWallet(ctx context.Context, walletName string, fn func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	_ = m.walletRPC.CloseWallet(ctx)
	err := m.walletRPC.OpenWallet(ctx, &walletrpc.OpenWalletRequest{
		Filename: walletName,
		Password: m.walletPass,
	})
	if err != nil {
		errLower := strings.ToLower(err.Error())
		if strings.Contains(errLower, "failed to open wallet") || strings.Contains(errLower, "does not exist") || strings.Contains(errLower, "file not found") {
			if cErr := m.walletRPC.CreateWallet(ctx, &walletrpc.CreateWalletRequest{
				Filename: walletName,
				Password: m.walletPass,
				Language: "English",
			}); cErr != nil {
				return fmt.Errorf("open wallet (%v) and create wallet failed: %w", err, cErr)
			}
		} else {
			return fmt.Errorf("open wallet failed: %w", err)
		}
	}
	defer func() { _ = m.walletRPC.CloseWallet(ctx) }()
	return fn()
}

func (m *MoneroClient) PrepareMultisig(ctx context.Context, walletName string) (string, error) {
	var info string
	err := m.withVaultWallet(ctx, walletName, func() error {
		resp, err := m.walletRPC.PrepareMultisig(ctx)
		if err != nil {
			return err
		}
		info = resp.MultisigInfo
		return nil
	})
	return info, err
}

func (m *MoneroClient) Make2of3Multisig(ctx context.Context, walletName string, peerInfos []string) (string, string, error) {
	var addr, info string
	err := m.withVaultWallet(ctx, walletName, func() error {
		resp, err := m.walletRPC.MakeMultisig(ctx, &walletrpc.MakeMultisigRequest{
			MultisigInfo: peerInfos,
			Threshold:    uint64(MultisigThreshold),
			Password:     m.walletPass,
		})
		if err != nil {
			return err
		}

        		addr = resp.Address
		info = resp.MultisigInfo
		return nil
	})
	return addr, info, err
}

func (m *MoneroClient) ExchangeMultisigKeys(ctx context.Context, walletName string, peerInfos []string) (string, string, error) {
	var addr, info string
	err := m.withVaultWallet(ctx, walletName, func() error {
		resp, err := m.walletRPC.ExchangeMultisigKeys(ctx, &walletrpc.ExchangeMultisigKeysRequest{
			MultisigInfo: peerInfos,
			Password:     m.walletPass,
		})
		if err != nil {
			return err
		}
		addr = resp.Address
		info = resp.MultisigInfo
		return nil
	})
	return addr, info, err
}

func (m *MoneroClient) GetVaultBalance(ctx context.Context, walletName string) (uint64, uint64, error) {
	var total, unlocked uint64
	err := m.withVaultWallet(ctx, walletName, func() error {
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

func (m *MoneroClient) VerifyPartyDeposit(ctx context.Context, walletName, txid, txKey, vaultAddr string, expectedMin uint64) (bool, error) {
	var ok bool
	err := m.withVaultWallet(ctx, walletName, func() error {
		resp, err := m.walletRPC.CheckTxKey(ctx, &walletrpc.CheckTxKeyRequest{
			Txid:    txid,
			TxKey:   txKey,
			Address: vaultAddr,
		})
		if err != nil {
			return err
		}
		// Require at least 1 confirmation (reject 0-conf / mempool-only deposits)
		ok = !resp.InPool && resp.Confirmations > 0 && resp.Received >= expectedMin
		return nil
	})
	return ok, err
}

func (m *MoneroClient) CreateMultisigPayoutTx(ctx context.Context, walletName string, destinations []walletrpc.Destination) (string, error) {
	var txHex string
	err := m.withVaultWallet(ctx, walletName, func() error {
		resp, err := m.walletRPC.Transfer(ctx, &walletrpc.TransferRequest{
			Destinations: destinations,
			GetTxHex:     true,
		})
		if err != nil {
			return err
		}
		if resp.Fee > MaxAcceptableFeePiconero {
			return fmt.Errorf("tx fee %d exceeds max acceptable %d", resp.Fee, MaxAcceptableFeePiconero)
		}
		if resp.MultisigTxset == "" {
			return errors.New("empty multisig_txset from transfer")
		}
		txHex = resp.MultisigTxset
		return nil
	})
	return txHex, err
}

func (m *MoneroClient) VerifyMultisigOutputs(ctx context.Context, walletName, multisigTxset string, expected map[string]uint64) error {
	return m.withVaultWallet(ctx, walletName, func() error {
		resp, err := m.walletRPC.DescribeTransfer(ctx, &walletrpc.DescribeTransferRequest{
			MultisigTxset: multisigTxset,
		})
		if err != nil {
			return err
		}
		if len(resp.Desc) == 0 {
			return errors.New("empty transfer description")
		}
		actual := make(map[string]uint64)
		for _, desc := range resp.Desc {
			if desc.Fee > MaxAcceptableFeePiconero {
				return fmt.Errorf("proposed fee %d exceeds maximum %d", desc.Fee, MaxAcceptableFeePiconero)
			}
			for _, rec := range desc.Recipients {
				actual[rec.Address] += rec.Amount
			}
		}
		// Reject any unexpected recipient addresses to prevent fund draining
		for addr := range actual {
			if _, ok := expected[addr]; !ok {
				return fmt.Errorf("unauthorized recipient address in multisig tx: %s", addr)
			}
		}
		for addr, amt := range expected {
			if actual[addr] < amt {
				return fmt.Errorf("recipient %s receives %d, expected at least %d", addr, actual[addr], amt)
			}
		}
		return nil
	})
}

func (m *MoneroClient) SignAndSubmitMultisig(ctx context.Context, walletName, multisigTxset string) (string, error) {
	var txHash string
	err := m.withVaultWallet(ctx, walletName, func() error {
		signResp, err := m.walletRPC.SignMultisig(ctx, &walletrpc.SignMultisigRequest{
			TxDataHex: multisigTxset,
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
		if len(subResp.TxHashList) == 0 {
			return errors.New("submit_multisig returned no tx hashes")
		}
		txHash = subResp.TxHashList[0]
		return nil
	})
	return txHash, err
}

// =============================================================================
// 8. ORACLE POOL, PAYOUT MATH & SETTLEMENT ENGINE
// =============================================================================

func ComputePayoutSplit(totalPool uint64) (winnerPayout, oracleFee uint64, err error) {
	if totalPool <= EstimatedTxFeePiconero {
		return 0, 0, errors.New("total pool too small to cover tx fee")
	}
	distributable := totalPool - EstimatedTxFeePiconero
	oracleFee = (distributable * OracleFeePercent) / 100
	winnerPayout = distributable - oracleFee
	return winnerPayout, oracleFee, nil
}

func ComputeDrawRefund(makerWager, bettorWager uint64) (makerRefund, bettorRefund uint64, err error) {
	halfFee := EstimatedTxFeePiconero / 2
	if makerWager <= halfFee || bettorWager <= halfFee {
		return 0, 0, errors.New("wagers too small to cover tx fee for draw refund")
	}
	return makerWager - halfFee, bettorWager - halfFee, nil
}

func ComputeScalarSplit(totalPool uint64, val, minVal, maxVal float64) (bettorPayout, makerPayout, oracleFee uint64, err error) {
	if maxVal <= minVal {
		return 0, 0, 0, errors.New("invalid scalar bounds")
	}
	winnerPool, oFee, err := ComputePayoutSplit(totalPool)
	if err != nil {
		return 0, 0, 0, err
	}
	ratio := (val - minVal) / (maxVal - minVal)
	if ratio < 0 {
		ratio = 0
	} else if ratio > 1 {
		ratio = 1
	}
	bettorPayout = uint64(math.Round(float64(winnerPool) * ratio))
	if bettorPayout > winnerPool {
		bettorPayout = winnerPool
	}
	makerPayout = winnerPool - bettorPayout
	return bettorPayout, makerPayout, oFee, nil
}

type OracleSystem struct {
	dht      *KademliaDHT
	identity *PersistedIdentity
}

func NewOracleSystem(dht *KademliaDHT, id *PersistedIdentity) *OracleSystem {
	return &OracleSystem{dht: dht, identity: id}
}

func (osys *OracleSystem) AnnounceAsOracle(ctx context.Context, stakeAmount uint64, stakeTxID, stakeProof string) error {
	if stakeAmount < MinOracleStakePiconero {
		return fmt.Errorf("oracle deposit must be at least %s", FormatXMR(MinOracleStakePiconero))
	}
	if len(strings.TrimSpace(stakeTxID)) < 64 {
		return errors.New("valid 64-char stake txid required")
	}
	if strings.TrimSpace(stakeProof) == "" {
		return errors.New("stake proof required")
	}
	osys.identity.mu.Lock()
	osys.identity.IsOracle = true
	osys.identity.OracleStake = stakeAmount
	osys.identity.OracleStakeTxID = stakeTxID
	osys.identity.OracleStakeProof = stakeProof
	info := OraclePoolInfo{
		PubKey:      osys.identity.PubKeyHex,
		I2PAddress:  osys.identity.I2PAddress,
		MoneroAddr:  osys.identity.MoneroPayoutAddr,
		StakeAmount: stakeAmount,
		StakeTxID:   stakeTxID,
		StakeProof:  stakeProof,
		Timestamp:   time.Now().Unix(),
	}
	osys.identity.mu.Unlock()

	sig, err := signData(osys.identity.PrivKeyHex, info.CanonicalBytes())
	if err != nil {
		return err
	}
	info.Signature = sig
	raw, _ := json.Marshal(info)
	return osys.dht.StoreSigned(ctx, "oracle:"+info.PubKey, string(raw))
}

func (osys *OracleSystem) GetActiveOracles(ctx context.Context) []OraclePoolInfo {
	vals := osys.dht.GetValuesWithPrefix(ctx, "oracle:")
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	var active []OraclePoolInfo

	osys.identity.mu.RLock()
	reps := osys.identity.OracleReputation
	osys.identity.mu.RUnlock()

	for _, v := range vals {
		var o OraclePoolInfo
		if err := json.Unmarshal([]byte(v), &o); err != nil {
			continue
		}
		if o.StakeAmount < MinOracleStakePiconero || len(o.StakeTxID) < 64 || o.StakeProof == "" || o.Timestamp < cutoff {
			continue
		}
		if rep, ok := reps[o.PubKey]; ok && rep.Slashed {
			continue
		}
		if !verifySignature(o.PubKey, o.CanonicalBytes(), o.Signature) {
			continue
		}
		active = append(active, o)
	}
	return active
}

func (osys *OracleSystem) SelectOracles(marketID string, pool []OraclePoolInfo, count int) []OraclePoolInfo {
	type scored struct {
		info  OraclePoolInfo
		score string
	}
	var list []scored
	for _, o := range pool {
		list = append(list, scored{
			info:  o,
			score: sha256Hash(marketID + "|" + o.PubKey + "|" + o.StakeTxID),
		})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].score < list[j].score
	})
	if len(list) > count {
		list = list[:count]
	}
	out := make([]OraclePoolInfo, len(list))
	for i := range list {
		out[i] = list[i].info
	}
	return out
}

func (osys *OracleSystem) UpdateOracleReputation(oraclePub string, accurate bool, slash bool) {
	osys.identity.mu.Lock()
	defer osys.identity.mu.Unlock()
	rep, ok := osys.identity.OracleReputation[oraclePub]
	if !ok {
		rep = &OracleRep{PubKey: oraclePub}
		osys.identity.OracleReputation[oraclePub] = rep
	}
	if accurate {
		rep.AccurateVotes++
	} else {
		rep.MissedRounds++
	}
	if slash {
		rep.Slashed = true
	}
}

type SettlementEngine struct {
	dht      *KademliaDHT
	monero   *MoneroClient
	identity *PersistedIdentity
	nonces   *NonceTracker
	dataDir  string
	password string
}

func NewSettlementEngine(dht *KademliaDHT, monero *MoneroClient, id *PersistedIdentity, dataDir, password string) *SettlementEngine {
	return &SettlementEngine{
		dht:      dht,
		monero:   monero,
		identity: id,
		nonces:   NewNonceTracker(),
		dataDir:  dataDir,
		password: password,
	}
}

func (s *SettlementEngine) RegisterHandlers() {
	s.dht.RegisterHandler(MSG_SETTLE_HAPPY, s.handleHappyPathIncoming)
	s.dht.RegisterHandler(MSG_FALLBACK_SIGN, s.handleFallbackSignRequest)
	s.dht.RegisterHandler(MSG_REFUND_REQ, s.handleRefundRequest)
	s.dht.RegisterHandler(MSG_VAULT_INIT, s.handleVaultInit)
	s.dht.RegisterHandler(MSG_VAULT_MSIG_ROUND, s.handleVaultMultisigRound)
	s.dht.RegisterHandler(MSG_VAULT_FUND_NOTIFY, s.handleVaultFundingNotify)
}

func (s *SettlementEngine) HasActiveDispute(ctx context.Context, marketID string) bool {
	vals := s.dht.GetValuesWithPrefix(ctx, "dispute:"+marketID+":")
	for _, v := range vals {
		var d DisputeProof
		if err := json.Unmarshal([]byte(v), &d); err == nil {
			if verifySignature(d.ChallengerPub, d.CanonicalBytes(), d.Signature) {
				return true
			}
		}
	}
	return false
}

func (s *SettlementEngine) verifyResolutionProof(market *Market, proof *ResolutionProof) error {
	if proof == nil || market == nil {
		return errors.New("missing market or resolution proof")
	}
	if len(market.SelectedOracles) == 0 {
		return errors.New("market has no selected oracles")
	}
	allowed := make(map[string]bool, len(market.SelectedOracles))
	for _, pub := range market.SelectedOracles {
		allowed[pub] = true
	}

	seen := make(map[string]bool)
	validCount := 0
	for _, v := range proof.Votes {
		if v.MarketID != market.MarketID {
			continue
		}
		if !allowed[v.OraclePub] {
			continue
		}
		if seen[v.OraclePub] {
			continue
		}
		if !strings.EqualFold(v.Outcome, proof.WinningOutcome) {
			continue
		}
		if market.MarketType == "scalar" {
			if math.Abs(v.ScalarValue-proof.ScalarResult) > 1e-6 {
				continue
			}
		}
		if !verifySignature(v.OraclePub, v.CanonicalBytes(), v.Signature) {
			continue
		}
		seen[v.OraclePub] = true
		validCount++
	}
	if validCount < OracleQuorum {
		return fmt.Errorf("insufficient oracle quorum: %d/%d", validCount, OracleQuorum)
	}
	return nil
}

func (s *SettlementEngine) resolveExpectedPayout(ctx context.Context, vault *MultisigVault, market *Market, proof *ResolutionProof) (map[string]uint64, error) {
	if s.HasActiveDispute(ctx, market.MarketID) {
		return nil, errors.New("market has an active dispute")
	}
	height, err := s.monero.GetBlockHeight(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot verify dispute deadline: %w", err)
	}
	if height < proof.DisputeDeadline {
		return nil, fmt.Errorf("dispute window active until block %d (current %d)", proof.DisputeDeadline, height)
	}

	totalPool := vault.MakerWagerPiconero + vault.BettorWagerPiconero
	expected := make(map[string]uint64)

	// Draw / Cancel / Invalid or same choice by Maker & Bettor in Binary/Categorical markets -> refund both
	isDrawOutcome := strings.EqualFold(proof.WinningOutcome, "DRAW") ||
		strings.EqualFold(proof.WinningOutcome, "CANCEL") ||
		strings.EqualFold(proof.WinningOutcome, "INVALID")
	isSameChoiceDraw := (market.MarketType == "binary" || market.MarketType == "categorical") &&
		vault.MakerChoice != "" &&
		strings.EqualFold(vault.MakerChoice, vault.BettorChoice)

	if isDrawOutcome || isSameChoiceDraw {
		makerRef, bettorRef, err := ComputeDrawRefund(vault.MakerWagerPiconero, vault.BettorWagerPiconero)
		if err != nil {
			return nil, err
		}
		if vault.MakerMoneroAddr == vault.BettorMoneroAddr {
			expected[vault.MakerMoneroAddr] = makerRef + bettorRef
		} else {
			expected[vault.MakerMoneroAddr] = makerRef
			expected[vault.BettorMoneroAddr] = bettorRef
		}
		return expected, nil
	}

	if market.MarketType == "scalar" {
		bettorAmt, makerAmt, oracleFee, err := ComputeScalarSplit(totalPool, proof.ScalarResult, market.ScalarMin, market.ScalarMax)
		if err != nil {
			return nil, err
		}
		if bettorAmt > 0 {
			expected[vault.BettorMoneroAddr] += bettorAmt
		}
		if makerAmt > 0 {
			expected[vault.MakerMoneroAddr] += makerAmt
		}
		if oracleFee > 0 && vault.OracleMoneroAddr != "" {
			expected[vault.OracleMoneroAddr] += oracleFee
		}
		return expected, nil
	}

	winnerAmt, oracleFee, err := ComputePayoutSplit(totalPool)
	if err != nil {
		return nil, err
	}
	var winnerAddr string
	if strings.EqualFold(proof.WinningOutcome, vault.BettorChoice) {
		winnerAddr = vault.BettorMoneroAddr
	} else if strings.EqualFold(proof.WinningOutcome, vault.MakerChoice) {
		winnerAddr = vault.MakerMoneroAddr
	} else {
		// Unmatched outcome defaults to draw refund rather than awarding Maker
		makerRef, bettorRef, err := ComputeDrawRefund(vault.MakerWagerPiconero, vault.BettorWagerPiconero)

				if err != nil {
			return nil, err
		}
		expected[vault.MakerMoneroAddr] += makerRef
		expected[vault.BettorMoneroAddr] += bettorRef
		return expected, nil
	}

	expected[winnerAddr] += winnerAmt
	if oracleFee > 0 && vault.OracleMoneroAddr != "" {
		expected[vault.OracleMoneroAddr] += oracleFee
	}
	return expected, nil
}

func (s *SettlementEngine) isVaultParticipant(vault *MultisigVault, pubKey string) bool {
	return pubKey != "" && (pubKey == vault.MakerPubKey || pubKey == vault.BettorPubKey || pubKey == vault.OraclePubKey)
}

func (s *SettlementEngine) InitiateHappyPathSettlement(ctx context.Context, vaultID string, proof *ResolutionProof) (string, error) {
	s.identity.mu.RLock()
	vault, vOk := s.identity.Vaults[vaultID]
	var market *Market
	var mOk bool
	if vOk {
		market, mOk = s.identity.ActiveMarkets[vault.MarketID]
	}
	s.identity.mu.RUnlock()

	if !vOk || !mOk {
		return "", errors.New("vault or market not found")
	}
	if vault.Status == "SETTLED" || vault.Status == "REFUNDED" {
		return "", errors.New("vault already finalized")
	}
	if err := s.verifyResolutionProof(market, proof); err != nil {
		return "", err
	}
	expected, err := s.resolveExpectedPayout(ctx, vault, market, proof)
	if err != nil {
		return "", err
	}
	var dests []walletrpc.Destination
	for addr, amt := range expected {
		dests = append(dests, walletrpc.Destination{Address: addr, Amount: amt})
	}
	txHex, err := s.monero.CreateMultisigPayoutTx(ctx, vault.WalletName, dests)
	if err != nil {
		return "", err
	}

	pkg := PayoutPackage{
		VaultID:      vault.VaultID,
		MarketID:     vault.MarketID,
		MultisigTx:   txHex,
		Proof:        proof,
		SenderPubKey: s.identity.PubKeyHex,
		Nonce:        randomNonce(),
		Timestamp:    time.Now().Unix(),
	}
	sig, err := signData(s.identity.PrivKeyHex, pkg.CanonicalBytes())
	if err != nil {
		return "", err
	}
	pkg.Signature = sig
	raw, _ := json.Marshal(pkg)

	targetI2P := vault.BettorI2P
	if s.identity.PubKeyHex == vault.BettorPubKey {
		targetI2P = vault.MakerI2P
	}
	resp, err := s.dht.SendDirect(ctx, targetI2P, DHTMessage{
		Type:   MSG_SETTLE_HAPPY,
		Sender: PeerInfo{ID: s.dht.selfID, I2PAddress: s.dht.selfAddr, LastSeen: time.Now().Unix()},
		Custom: string(raw),
	})
	if err != nil {
		return "", err
	}
	if resp == nil || !strings.HasPrefix(resp.Custom, "OK:") {
		msg := "empty response"
		if resp != nil {
			msg = resp.Custom
		}
		return "", fmt.Errorf("counterparty rejected settlement: %s", msg)
	}
	txHash := strings.TrimPrefix(resp.Custom, "OK:")

	s.identity.mu.Lock()
	vault.Status = "SETTLED"
	vault.PayoutTxID = txHash
	s.identity.mu.Unlock()
	_ = SaveIdentity(s.dataDir, s.identity, s.password)
	return txHash, nil
}

func (s *SettlementEngine) handleHappyPathIncoming(sender PeerInfo, raw string) string {
	var pkg PayoutPackage
	if err := json.Unmarshal([]byte(raw), &pkg); err != nil {
		return "ERR:bad_json"
	}
	if !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return "ERR:replay_or_expired"
	}
	if !verifySignature(pkg.SenderPubKey, pkg.CanonicalBytes(), pkg.Signature) {
		return "ERR:bad_sig"
	}

	s.identity.mu.RLock()
	vault, vOk := s.identity.Vaults[pkg.VaultID]
	market, mOk := s.identity.ActiveMarkets[pkg.MarketID]
	s.identity.mu.RUnlock()
	if !vOk || !mOk {
		return "ERR:unknown_vault_or_market"
	}
	if !s.isVaultParticipant(vault, pkg.SenderPubKey) {
		return "ERR:unauthorized_sender"
	}
	if vault.Status == "SETTLED" || vault.Status == "REFUNDED" {
		return "ERR:already_finalized"
	}
	if err := s.verifyResolutionProof(market, pkg.Proof); err != nil {
		return "ERR:" + err.Error()
	}

	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()

	expected, err := s.resolveExpectedPayout(ctx, vault, market, pkg.Proof)
	if err != nil {
		return "ERR:" + err.Error()
	}
	if err := s.monero.VerifyMultisigOutputs(ctx, vault.WalletName, pkg.MultisigTx, expected); err != nil {
		return "ERR:" + err.Error()
	}
	txHash, err := s.monero.SignAndSubmitMultisig(ctx, vault.WalletName, pkg.MultisigTx)
	if err != nil {
		return "ERR:" + err.Error()
	}

	s.identity.mu.Lock()
	vault.Status = "SETTLED"
	vault.PayoutTxID = txHash
	s.identity.mu.Unlock()
	_ = SaveIdentity(s.dataDir, s.identity, s.password)
	return "OK:" + txHash
}

func (s *SettlementEngine) handleFallbackSignRequest(sender PeerInfo, raw string) string {
	var pkg PayoutPackage
	if err := json.Unmarshal([]byte(raw), &pkg); err != nil {
		return "ERR:bad_json"
	}
	if !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return "ERR:replay_or_expired"
	}
	if !verifySignature(pkg.SenderPubKey, pkg.CanonicalBytes(), pkg.Signature) {
		return "ERR:bad_sig"
	}

	s.identity.mu.RLock()
	vault, vOk := s.identity.Vaults[pkg.VaultID]
	market, mOk := s.identity.ActiveMarkets[pkg.MarketID]
	s.identity.mu.RUnlock()
	if !vOk || !mOk {
		return "ERR:unknown_vault"
	}
	if !s.isVaultParticipant(vault, pkg.SenderPubKey) {
		return "ERR:unauthorized_sender"
	}
	if vault.Status == "SETTLED" || vault.Status == "REFUNDED" {
		return "ERR:already_finalized"
	}
	if err := s.verifyResolutionProof(market, pkg.Proof); err != nil {
		return "ERR:" + err.Error()
	}

	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()
	expected, err := s.resolveExpectedPayout(ctx, vault, market, pkg.Proof)
	if err != nil {
		return "ERR:" + err.Error()
	}
	if err := s.monero.VerifyMultisigOutputs(ctx, vault.WalletName, pkg.MultisigTx, expected); err != nil {
		return "ERR:" + err.Error()
	}
	txHash, err := s.monero.SignAndSubmitMultisig(ctx, vault.WalletName, pkg.MultisigTx)
	if err != nil {
		return "ERR:" + err.Error()
	}

	s.identity.mu.Lock()
	vault.Status = "SETTLED"
	vault.PayoutTxID = txHash
	s.identity.mu.Unlock()
	_ = SaveIdentity(s.dataDir, s.identity, s.password)
	return "OK:" + txHash
}

func (s *SettlementEngine) handleRefundRequest(sender PeerInfo, raw string) string {
	var pkg PayoutPackage
	if err := json.Unmarshal([]byte(raw), &pkg); err != nil {
		return "ERR:bad_json"
	}
	if !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return "ERR:replay_or_expired"
	}
	if !verifySignature(pkg.SenderPubKey, pkg.CanonicalBytes(), pkg.Signature) {
		return "ERR:bad_sig"
	}

	s.identity.mu.RLock()
	vault, vOk := s.identity.Vaults[pkg.VaultID]
	s.identity.mu.RUnlock()
	if !vOk {
		return "ERR:unknown_vault"
	}
	if !s.isVaultParticipant(vault, pkg.SenderPubKey) {
		return "ERR:unauthorized_sender"
	}
	if vault.Status == "SETTLED" || vault.Status == "REFUNDED" {
		return "ERR:already_finalized"
	}
	if time.Now().Unix() < vault.FundingDeadline {
		return "ERR:funding_window_not_expired"
	}

	expected := make(map[string]uint64)
	if vault.MakerFunded && !vault.BettorFunded {
		if vault.MakerWagerPiconero <= EstimatedTxFeePiconero {
			return "ERR:wager_too_small"
		}
		expected[vault.MakerMoneroAddr] = vault.MakerWagerPiconero - EstimatedTxFeePiconero
	} else if vault.BettorFunded && !vault.MakerFunded {
		if vault.BettorWagerPiconero <= EstimatedTxFeePiconero {
			return "ERR:wager_too_small"
		}
		expected[vault.BettorMoneroAddr] = vault.BettorWagerPiconero - EstimatedTxFeePiconero
	} else {
		return "ERR:not_single_sided_funding"
	}

	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()
	if err := s.monero.VerifyMultisigOutputs(ctx, vault.WalletName, pkg.MultisigTx, expected); err != nil {
		return "ERR:" + err.Error()
	}
	txHash, err := s.monero.SignAndSubmitMultisig(ctx, vault.WalletName, pkg.MultisigTx)
	if err != nil {
		return "ERR:" + err.Error()
	}

	s.identity.mu.Lock()
	vault.Status = "REFUNDED"
	vault.PayoutTxID = txHash
	s.identity.mu.Unlock()
	_ = SaveIdentity(s.dataDir, s.identity, s.password)
	return "OK:" + txHash
}

func (s *SettlementEngine) handleVaultInit(sender PeerInfo, raw string) string {
	var pkg VaultInitPackage
	if err := json.Unmarshal([]byte(raw), &pkg); err != nil {
		return "ERR:bad_json"
	}
	if !s.nonces.CheckAndMark(pkg.Nonce, pkg.Timestamp) {
		return "ERR:replay_or_expired"
	}
	if !verifySignature(pkg.Vault.BettorPubKey, pkg.CanonicalBytes(), pkg.Signature) {
		return "ERR:bad_sig"
	}
	if !isValidVaultID(pkg.Vault.VaultID) {
		return "ERR:invalid_vault_id"
	}

	ctx, cancel := context.WithTimeout(context.Background(), MoneroRPCTimeout)
	defer cancel()
	prepInfo, err := s.monero.PrepareMultisig(ctx, pkg.Vault.WalletName)
	if err != nil {
		return "ERR:" + err.Error()
	}

	v := pkg.Vault
	if v.PeerRoundInfos == nil {
		v.PeerRoundInfos = make(map[string]string)
	}
	v.LocalPrepareInfo = prepInfo
	v.Status = "KEY_EXCHANGE"

	s.identity.mu.Lock()
	s.identity.Vaults[v.VaultID] = &v
	s.identity.mu.Unlock()
	_ = SaveIdentity(s.dataDir, s.identity, s.password)
	return "OK:" + prepInfo
}

func (s *SettlementEngine) handleVaultMultisigRound(sender PeerInfo, raw string) string {
	var msg VaultMultisigMsg
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		return "ERR:bad_json"
	}
	if !s.nonces.CheckAndMark(msg.Nonce, msg.Timestamp) {
		return "ERR:replay_or_expired"
	}
	if !verifySignature(msg.SenderPubKey, msg.CanonicalBytes(), msg.Signature) {
		return "ERR:bad_sig"
	}

	s.identity.mu.Lock()
	vault, ok := s.identity.Vaults[msg.VaultID]
	if !ok {
		s.identity.mu.Unlock()
		return "ERR:unknown_vault"
	}
	if !s.isVaultParticipant(vault, msg.SenderPubKey) {
		s.identity.mu.Unlock()
		return "ERR:unauthorized_sender"
	}
	if vault.PeerRoundInfos == nil {
		vault.PeerRoundInfos = make(map[string]string)
	}
	vault.PeerRoundInfos[fmt.Sprintf("r%d:%s", msg.Round, msg.SenderPubKey)] = msg.Info
	if msg.VaultAddress != "" && vault.VaultAddress == "" {
		vault.VaultAddress = msg.VaultAddress
		vault.MultisigReady = true
		vault.Status = "FUNDING"
	}
	s.identity.mu.Unlock()
	_ = SaveIdentity(s.dataDir, s.identity, s.password)
	return "OK"
}

func (s *SettlementEngine) handleVaultFundingNotify(sender PeerInfo, raw string) string {
	var msg VaultFundingNotify
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		return "ERR:bad_json"
	}
	if !s.nonces.CheckAndMark(msg.Nonce, msg.Timestamp) {
		return "ERR:replay_or_expired"
	}
	if !verifySignature(msg.SenderPubKey, msg.CanonicalBytes(), msg.Signature) {
		return "ERR:bad_sig"
	}

	s.identity.mu.Lock()
	vault, ok := s.identity.Vaults[msg.VaultID]
	if !ok {
		s.identity.mu.Unlock()
		return "ERR:unknown_vault"
	}
	if msg.SenderPubKey == vault.MakerPubKey {
		vault.MakerFundingTxID = msg.TxID
		vault.MakerFundingTxKey = msg.TxKey
	} else if msg.SenderPubKey == vault.BettorPubKey {
		vault.BettorFundingTxID = msg.TxID
		vault.BettorFundingTxKey = msg.TxKey
	} else {
		s.identity.mu.Unlock()
		return "ERR:unauthorized_sender"
	}
	s.identity.mu.Unlock()
	_ = SaveIdentity(s.dataDir, s.identity, s.password)
	return "OK"
}

func (s *SettlementEngine) StartWatchtower(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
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

	now := time.Now().Unix()
	for _, v := range vaults {
		s.identity.mu.RLock()
		status := v.Status
		vaultAddr := v.VaultAddress
		makerTx, makerKey, makerWager, makerFunded := v.MakerFundingTxID, v.MakerFundingTxKey, v.MakerWagerPiconero, v.MakerFunded
		bettorTx, bettorKey, bettorWager, bettorFunded := v.BettorFundingTxID, v.BettorFundingTxKey, v.BettorWagerPiconero, v.BettorFunded
		deadline := v.FundingDeadline
		s.identity.mu.RUnlock()

		if status == "FUNDING" && vaultAddr != "" {
			if !makerFunded && makerTx != "" && makerKey != "" {
				if ok, err := s.monero.VerifyPartyDeposit(ctx, v.WalletName, makerTx, makerKey, vaultAddr, makerWager); err == nil && ok {
					s.identity.mu.Lock()
					v.MakerFunded = true
					makerFunded = true
					s.identity.mu.Unlock()
				}
			}
			if !bettorFunded && bettorTx != "" && bettorKey != "" {
				if ok, err := s.monero.VerifyPartyDeposit(ctx, v.WalletName, bettorTx, bettorKey, vaultAddr, bettorWager); err == nil && ok {
					s.identity.mu.Lock()
					v.BettorFunded = true
					bettorFunded = true
					s.identity.mu.Unlock()
				}
			}
			if makerFunded && bettorFunded {
				s.identity.mu.Lock()
				v.Status = "FUNDED"
				s.identity.mu.Unlock()
				_ = SaveIdentity(s.dataDir, s.identity, s.password)
			} else if now > deadline && (makerFunded != bettorFunded) {
				log.Printf("[Watchtower] Vault %s funding timeout reached; partial refund eligible.", v.VaultID)
			}
		}
	}
}

// =============================================================================
// 9. PREDICTION CLIENT, HTTP API & CLI
// =============================================================================

type PredictionClient struct {
	identity   *PersistedIdentity
	network    NetworkTransport
	dht        *KademliaDHT
	monero     *MoneroClient
	oracles    *OracleSystem
	settlement *SettlementEngine
	dataDir    string
	password   string
}

func NewPredictionClient(id *PersistedIdentity, netw NetworkTransport, monero *MoneroClient, dataDir, password string) *PredictionClient {
	dht := NewKademliaDHT(id.PubKeyHex, id.PrivKeyHex, netw)
	oracles := NewOracleSystem(dht, id)
	settlement := NewSettlementEngine(dht, monero, id, dataDir, password)
	settlement.RegisterHandlers()

	return &PredictionClient{
		identity:   id,
		network:    netw,
		dht:        dht,
		monero:     monero,
		oracles:    oracles,
		settlement: settlement,
		dataDir:    dataDir,
		password:   password,
	}
}

func (c *PredictionClient) StartHTTPAPI(ctx context.Context, addr string) {
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":   "ok",
			"protocol": GenesisHash,
			"i2p_addr": c.identity.I2PAddress,
		})
	})

	mux.HandleFunc("/markets", func(w http.ResponseWriter, r *http.Request) {
		c.identity.mu.RLock()
		list := make([]*Market, 0, len(c.identity.ActiveMarkets))
		for _, m := range c.identity.ActiveMarkets {
			list = append(list, m)
		}
		c.identity.mu.RUnlock()
		writeJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("/oracles", func(w http.ResponseWriter, r *http.Request) {
		oracles := c.oracles.GetActiveOracles(r.Context())
		if oracles == nil {
			oracles = []OraclePoolInfo{}
		}
		writeJSON(w, http.StatusOK, oracles)
	})

	mux.HandleFunc("/vaults", func(w http.ResponseWriter, r *http.Request) {
		c.identity.mu.RLock()
		list := make([]*MultisigVault, 0, len(c.identity.Vaults))
		for _, v := range c.identity.Vaults {
			list = append(list, v)
		}
		c.identity.mu.RUnlock()
		writeJSON(w, http.StatusOK, list)
	})

	srv := &http.Server{Addr: addr, Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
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
				log.Printf("I2P listener stopped: %v", err)
			}
		}()
		c.identity.mu.RLock()
		peers := append([]string{}, c.identity.KnownPeers...)
		c.identity.mu.RUnlock()
		if len(peers) > 0 {
			go c.dht.Bootstrap(ctx, peers)
		}
	}
	go c.settlement.StartWatchtower(ctx)
	if apiAddr != "" {
		c.StartHTTPAPI(ctx, apiAddr)
	}

	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println("\n=== UnfortunateRiver Prediction Market ===")
		fmt.Printf("I2P: %s | PubKey: %s\n", c.identity.I2PAddress, shortID(c.identity.PubKeyHex, 16))
		fmt.Printf("Min Bet: %s | Oracle Deposit: %s\n", FormatXMR(DefaultMinBetPiconero), FormatXMR(MinOracleStakePiconero))
		fmt.Println("1. Post Market")
		fmt.Println("2. Browse & Search Markets")
		fmt.Println("3. Accept / Bet on Market (Create 2-of-3 Multisig Vault)")
		fmt.Println("4. Announce as Oracle (0.50 XMR deposit)")
		fmt.Println("5. View Active Oracles")
		fmt.Println("6. Vote / Resolve Market")
		fmt.Println("7. Submit Dispute Proof")
		fmt.Println("8. Export Settlement Receipt")
		fmt.Println("9. Export / Import Encrypted Recovery Bundle")
		fmt.Println("10. Show Identity & Add Peer")
		fmt.Println("0. Exit")
		fmt.Print("> ")

		choice, _ := reader.ReadString('\n')
		choice = strings.TrimSpace(choice)

		switch choice {
		case "1":
			c.cliPostMarket(ctx, reader)
		case "2":
			c.cliBrowseMarkets(ctx, reader)
		case "3":
			c.cliAcceptMarket(ctx, reader)
		case "4":
			c.cliAnnounceOracle(ctx, reader)
		case "5":
			oracles := c.oracles.GetActiveOracles(ctx)
			fmt.Printf("Active Oracles (%d):\n", len(oracles))
			for _, o := range oracles {
				fmt.Printf("- %s... | %s | Stake: %s\n", shortID(o.PubKey, 12), o.I2PAddress, FormatXMR(o.StakeAmount))
			}
		case "6":
			c.cliVoteMarket(ctx, reader)
		case "7":
			c.cliDisputeMarket(ctx, reader)
		case "8":
			c.cliExportReceipt(reader)
		case "9":
			c.cliRecoveryBundle(reader)
		case "10":
			fmt.Printf("PubKey: %s\nI2P: %s\nMonero Payout: %s\n", c.identity.PubKeyHex, c.identity.I2PAddress, c.identity.MoneroPayoutAddr)
			fmt.Print("Add peer b32.i2p address (blank to skip): ")
			p, _ := reader.ReadString('\n')
			p = strings.TrimSpace(p)
			if isValidI2PAddress(p) {
				c.identity.mu.Lock()
				c.identity.KnownPeers = deduplicateStrings(append(c.identity.KnownPeers, p))
				c.identity.mu.Unlock()
				c.dht.Bootstrap(ctx, []string{p})
				_ = SaveIdentity(c.dataDir, c.identity, c.password)
				fmt.Println("Peer added.")
			} else if p != "" {
				fmt.Println("Invalid .b32.i2p address.")
			}
		case "0":
			return
		}
	}
}

func (c *PredictionClient) cliPostMarket(ctx context.Context, reader *bufio.Reader) {
	fmt.Print("Question: ")
	q, _ := reader.ReadString('\n')
	q = strings.TrimSpace(q)

	fmt.Print("Type (1=binary, 2=categorical, 3=scalar): ")
	tChoice, _ := reader.ReadString('\n')
	tChoice = strings.TrimSpace(tChoice)

	mType := "binary"
	outcomes := []string{"YES", "NO"}
	var makerChoice string
	var sMin, sMax float64
	var sUnit string

	switch tChoice {
	case "2":
		mType = "categorical"
		fmt.Print("Comma-separated outcomes: ")
		rawOut, _ := reader.ReadString('\n')
		var parsed []string
		for _, o := range strings.Split(rawOut, ",") {
			if tr := strings.TrimSpace(o); tr != "" {
				parsed = append(parsed, tr)
			}
		}
		if len(parsed) < 2 {
			fmt.Println("At least 2 outcomes required.")
			return
		}
		outcomes = parsed
	case "3":
		mType = "scalar"
		outcomes = nil
		fmt.Print("Scalar Min: ")
		minStr, _ := reader.ReadString('\n')
		sMin, _ = strconv.ParseFloat(strings.TrimSpace(minStr), 64)
		fmt.Print("Scalar Max: ")
		maxStr, _ := reader.ReadString('\n')
		sMax, _ = strconv.ParseFloat(strings.TrimSpace(maxStr), 64)
		if sMax <= sMin {
			fmt.Println("Scalar Max must be greater than Scalar Min.")
			return
		}
		fmt.Print("Scalar Unit (e.g. USD): ")
		uStr, _ := reader.ReadString('\n')
		sUnit = strings.TrimSpace(uStr)
	}

	if mType == "binary" || mType == "categorical" {
		fmt.Printf("Outcomes: %v\nMaker backed outcome: ", outcomes)
		mc, _ := reader.ReadString('\n')
		mc = strings.TrimSpace(mc)
		valid := false
		for _, o := range outcomes {
			if strings.EqualFold(o, mc) {
				makerChoice = o
				valid = true
				break
			}
		}
		if !valid {
			fmt.Println("Maker outcome must match one of the listed outcomes.")
			return
		}
	}

	fmt.Print("Total Liquidity (XMR): ")
	liqStr, _ := reader.ReadString('\n')
	liq, err := parseXMRToPiconero(liqStr)
	if err != nil || liq < MinBetSizePiconero {
		fmt.Printf("Invalid liquidity: %v\n", err)
		return
	}

	fmt.Print("Close block height (0 for default +720 blocks): ")
	cbStr, _ := reader.ReadString('\n')
	closeBlock, _ := strconv.ParseUint(strings.TrimSpace(cbStr), 10, 64)
	if closeBlock == 0 {
		if h, hErr := c.monero.GetBlockHeight(ctx); hErr == nil {
			closeBlock = h + 720
		} else {
			closeBlock = 720
		}
	}

	now := time.Now().Unix()
	marketID := sha256Hash(c.identity.PubKeyHex + "|" + q + "|" + strconv.FormatInt(now, 10) + "|" + randomNonce())

	pool := c.oracles.GetActiveOracles(ctx)
	selected := c.oracles.SelectOracles(marketID, pool, DefaultOracleCount)
	var selPubs, selI2P []string
	for _, o := range selected {
		selPubs = append(selPubs, o.PubKey)
		selI2P = append(selI2P, o.I2PAddress)
	}

	m := Market{
		MarketID:               marketID,
		Question:               q,
		MarketType:             mType,
		Outcomes:               outcomes,
		MakerChoice:            makerChoice,
		ScalarMin:              sMin,
		ScalarMax:              sMax,
		ScalarUnit:             sUnit,
		MakerPubKey:            c.identity.PubKeyHex,
		MakerI2P:               c.identity.I2PAddress,
		MakerMoneroAddr:        c.identity.MoneroPayoutAddr,
		TotalLiquidityPiconero: liq,
		MinBetPiconero:         DefaultMinBetPiconero,
		OddsNumerator:          1,
		OddsDenominator:        1,
		CloseBlockHeight:       closeBlock,
		SelectedOracles:        selPubs,
		OracleI2PAddrs:         selI2P,
		CreatedAt:              now,
		Status:                 "OPEN",
	}
	sig, err := signData(c.identity.PrivKeyHex, m.CanonicalBytes())
	if err != nil {
		fmt.Printf("Sign market failed: %v\n", err)
		return
	}
	m.Signature = sig

	raw, _ := json.Marshal(m)
	if err := c.dht.StoreSigned(ctx, "market:"+m.MarketID, string(raw)); err != nil {
		fmt.Printf("Publish failed: %v\n", err)
		return
	}
	c.identity.mu.Lock()
	c.identity.ActiveMarkets[m.MarketID] = &m
	c.identity.mu.Unlock()
	_ = SaveIdentity(c.dataDir, c.identity, c.password)
	fmt.Printf("Market posted: %s\n", m.MarketID)
}

func (c *PredictionClient) cliBrowseMarkets(ctx context.Context, reader *bufio.Reader) {
	fmt.Print("Search keyword (blank for all): ")
	kw, _ := reader.ReadString('\n')
	kw = strings.ToLower(strings.TrimSpace(kw))

	vals := c.dht.GetValuesWithPrefix(ctx, "market:")
	for _, v := range vals {
		var m Market
		if err := json.Unmarshal([]byte(v), &m); err != nil {
			continue
		}
		if !verifySignature(m.MakerPubKey, m.CanonicalBytes(), m.Signature) {
			continue
		}
		if kw != "" && !strings.Contains(strings.ToLower(m.Question), kw) {
			continue
		}
		c.identity.mu.Lock()
		c.identity.ActiveMarkets[m.MarketID] = &m
		c.identity.mu.Unlock()
		fmt.Printf("- [%s] %s (%s) | Maker: %s | Pool: %s | Status: %s\n",
			shortID(m.MarketID, 12), m.Question, m.MarketType, m.MakerChoice, FormatXMR(m.TotalLiquidityPiconero), m.Status)
	}
}

func (c *PredictionClient) cliAcceptMarket(ctx context.Context, reader *bufio.Reader) {
	fmt.Print("Market ID: ")
	mID, _ := reader.ReadString('\n')
	mID = strings.TrimSpace(mID)

	c.identity.mu.RLock()
	market, ok := c.identity.ActiveMarkets[mID]
	c.identity.mu.RUnlock()
	if !ok {
		if raw, found := c.dht.GetValue(ctx, "market:"+mID); found {
			var m Market
			if json.Unmarshal([]byte(raw), &m) == nil && verifySignature(m.MakerPubKey, m.CanonicalBytes(), m.Signature) {
				market = &m
				ok = true
			}
		}
	}
	if !ok {
		fmt.Println("Market not found.")
		return
	}

	var bettorChoice string
	if market.MarketType == "binary" || market.MarketType == "categorical" {
		fmt.Printf("Outcomes: %v (Maker backed: %s)\nYour outcome: ", market.Outcomes, market.MakerChoice)
		bc, _ := reader.ReadString('\n')
		bc = strings.TrimSpace(bc)
		valid := false
		for _, o := range market.Outcomes {
			if strings.EqualFold(o, bc) {
				bettorChoice = o
				valid = true
				break
			}
		}
		if !valid {
			fmt.Println("Invalid outcome.")
			return
		}
		if strings.EqualFold(bettorChoice, market.MakerChoice) {
			fmt.Println("Note: Both Maker and Bettor chose the same outcome; settlement will refund both parties in a draw.")
		}
	}

	fmt.Print("Wager amount (XMR): ")
	wStr, _ := reader.ReadString('\n')
	wager, err := parseXMRToPiconero(wStr)
	if err != nil || wager < market.MinBetPiconero {
		fmt.Printf("Invalid wager: %v\n", err)
		return
	}

	oraclePub, oracleI2P := "", ""
	if len(market.SelectedOracles) > 0 {
		oraclePub = market.SelectedOracles[0]
		if len(market.OracleI2PAddrs) > 0 {
			oracleI2P = market.OracleI2PAddrs[0]
		}
	}

	vaultID := sha256Hash(market.MarketID + "|" + c.identity.PubKeyHex + "|" + randomNonce())
	vault := MultisigVault{
		VaultID:             vaultID,
		MarketID:            market.MarketID,
		WalletName:          "vault_" + shortID(vaultID, 16),
		MakerPubKey:         market.MakerPubKey,
		MakerI2P:            market.MakerI2P,
		MakerMoneroAddr:     market.MakerMoneroAddr,
		MakerChoice:         market.MakerChoice,
		MakerWagerPiconero:  wager,
		BettorPubKey:        c.identity.PubKeyHex,
		BettorI2P:           c.identity.I2PAddress,
		BettorMoneroAddr:    c.identity.MoneroPayoutAddr,
		BettorChoice:        bettorChoice,
		BettorWagerPiconero: wager,
		OraclePubKey:        oraclePub,
		OracleI2P:           oracleI2P,
		PeerRoundInfos:      make(map[string]string),
		CreatedAt:           time.Now().Unix(),
		FundingDeadline:     time.Now().Add(FundingTimeoutHours).Unix(),
		Status:              "INIT",
	}

	prepInfo, err := c.monero.PrepareMultisig(ctx, vault.WalletName)
	if err != nil {
		fmt.Printf("Monero PrepareMultisig failed: %v\n", err)
		return
	}
	vault.LocalPrepareInfo = prepInfo
	vault.Status = "KEY_EXCHANGE"

	initPkg := VaultInitPackage{
		Vault:     vault,
		Nonce:     randomNonce(),
		Timestamp: time.Now().Unix(),
	}
	sig, err := signData(c.identity.PrivKeyHex, initPkg.CanonicalBytes())
	if err != nil {
		fmt.Printf("Sign failed: %v\n", err)
		return
	}
	initPkg.Signature = sig
	rawPkg, _ := json.Marshal(initPkg)

	resp, err := c.dht.SendDirect(ctx, market.MakerI2P, DHTMessage{
		Type:   MSG_VAULT_INIT,
		Sender: PeerInfo{ID: c.dht.selfID, I2PAddress: c.dht.selfAddr, LastSeen: time.Now().Unix()},
		Custom: string(rawPkg),
	})
	if err != nil || resp == nil || !strings.HasPrefix(resp.Custom, "OK:") {
		fmt.Printf("Maker vault init failed: %v\n", err)
		return
	}
	vault.PeerRoundInfos["r0:"+market.MakerPubKey] = strings.TrimPrefix(resp.Custom, "OK:")

	c.identity.mu.Lock()
	c.identity.Vaults[vault.VaultID] = &vault
	c.identity.mu.Unlock()
	_ = SaveIdentity(c.dataDir, c.identity, c.password)
	fmt.Printf("Vault %s initialized and in KEY_EXCHANGE.\n", vault.VaultID)
}

func (c *PredictionClient) cliAnnounceOracle(ctx context.Context, reader *bufio.Reader) {
	fmt.Print("Stake Amount (XMR, min 0.50): ")
	amtStr, _ := reader.ReadString('\n')
	amt, err := parseXMRToPiconero(amtStr)
	if err != nil {
		fmt.Printf("Invalid amount: %v\n", err)
		return
	}
	fmt.Print("Stake TxID (64 hex chars): ")
	txid, _ := reader.ReadString('\n')
	fmt.Print("Stake Proof (Monero tx proof): ")
	proof, _ := reader.ReadString('\n')

	if err := c.oracles.AnnounceAsOracle(ctx, amt, strings.TrimSpace(txid), strings.TrimSpace(proof)); err != nil {
		fmt.Printf("Announce failed: %v\n", err)
		return
	}
	_ = SaveIdentity(c.dataDir, c.identity, c.password)
	fmt.Println("Announced as oracle.")
}

func (c *PredictionClient) cliVoteMarket(ctx context.Context, reader *bufio.Reader) {
	fmt.Print("Market ID: ")
	mID, _ := reader.ReadString('\n')
	mID = strings.TrimSpace(mID)

	c.identity.mu.RLock()
	market, ok := c.identity.ActiveMarkets[mID]
	c.identity.mu.RUnlock()
	if !ok {
		fmt.Println("Market not found locally; browse markets first.")
		return
	}

	isSelected := false
	for _, pub := range market.SelectedOracles {
		if pub == c.identity.PubKeyHex {
			isSelected = true
			break
		}
	}
	if !isSelected {
		fmt.Println("You are not a selected oracle for this market.")
		return
	}

	height, err := c.monero.GetBlockHeight(ctx)
	if err != nil {
		fmt.Printf("Warning: could not fetch block height (%v)\n", err)
	} else if height < market.CloseBlockHeight {
		fmt.Printf("Market has not closed yet (current %d < close %d).\n", height, market.CloseBlockHeight)
		return
	}

	fmt.Print("Winning outcome (or DRAW/CANCEL/INVALID): ")
	outcome, _ := reader.ReadString('\n')
	outcome = strings.TrimSpace(outcome)

	var scalarVal float64
	if market.MarketType == "scalar" {
		fmt.Print("Scalar value: ")
		svStr, _ := reader.ReadString('\n')
		scalarVal, _ = strconv.ParseFloat(strings.TrimSpace(svStr), 64)
	}

	vote := OracleVote{
		MarketID:    mID,
		OraclePub:   c.identity.PubKeyHex,
		Outcome:     outcome,
		ScalarValue: scalarVal,
		BlockHeight: height,
		Timestamp:   time.Now().Unix(),
	}
	sig, err := signData(c.identity.PrivKeyHex, vote.CanonicalBytes())
	if err != nil {
		fmt.Printf("Sign vote failed: %v\n", err)
		return
	}
	vote.Signature = sig
	raw, _ := json.Marshal(vote)
	if err := c.dht.StoreSigned(ctx, fmt.Sprintf("oracle_vote:%s:%s", mID, c.identity.PubKeyHex), string(raw)); err != nil {
		fmt.Printf("Publish vote failed: %v\n", err)
		return
	}
	fmt.Println("Vote published. Checking quorum...")

	// Aggregate votes into ResolutionProof if quorum reached
	voteVals := c.dht.GetValuesWithPrefix(ctx, "oracle_vote:"+mID+":")
	var matching []OracleVote
	for _, vv := range voteVals {
		var ov OracleVote
		if json.Unmarshal([]byte(vv), &ov) == nil && verifySignature(ov.OraclePub, ov.CanonicalBytes(), ov.Signature) {
			if strings.EqualFold(ov.Outcome, outcome) {
				matching = append(matching, ov)
			}
		}
	}
	if len(matching) >= OracleQuorum {
		proof := ResolutionProof{
			MarketID:        mID,
			WinningOutcome:  outcome,
			ScalarResult:    scalarVal,
			ResolvedAtBlock: height,
			DisputeDeadline: height + DisputeWindowBlocks,
			Votes:           matching,
		}
		pRaw, _ := json.Marshal(proof)

				if err := c.dht.StoreSigned(ctx, "resolution:"+mID, string(pRaw)); err == nil {
			fmt.Printf("Quorum reached (%d votes). Resolution published; dispute window ends at block %d.\n", len(matching), proof.DisputeDeadline)
		}
	}
}

func (c *PredictionClient) cliDisputeMarket(ctx context.Context, reader *bufio.Reader) {
	fmt.Print("Market ID: ")
	mID, _ := reader.ReadString('\n')
	fmt.Print("Reason: ")
	reason, _ := reader.ReadString('\n')
	fmt.Print("Evidence: ")
	ev, _ := reader.ReadString('\n')

	height, _ := c.monero.GetBlockHeight(ctx)
	d := DisputeProof{
		MarketID:      strings.TrimSpace(mID),
		ChallengerPub: c.identity.PubKeyHex,
		Reason:        strings.TrimSpace(reason),
		Evidence:      strings.TrimSpace(ev),
		BlockHeight:   height,
		Timestamp:     time.Now().Unix(),
	}
	sig, err := signData(c.identity.PrivKeyHex, d.CanonicalBytes())
	if err != nil {
		fmt.Printf("Sign dispute failed: %v\n", err)
		return
	}
	d.Signature = sig
	raw, _ := json.Marshal(d)
	if err := c.dht.StoreSigned(ctx, fmt.Sprintf("dispute:%s:%s", d.MarketID, c.identity.PubKeyHex), string(raw)); err != nil {
		fmt.Printf("Failed to submit dispute: %v\n", err)
		return
	}
	fmt.Println("Dispute submitted.")
}

func (c *PredictionClient) cliExportReceipt(reader *bufio.Reader) {
	fmt.Print("Vault ID: ")
	vID, _ := reader.ReadString('\n')
	vID = strings.TrimSpace(vID)

	c.identity.mu.RLock()
	v, ok := c.identity.Vaults[vID]
	c.identity.mu.RUnlock()
	if !ok {
		fmt.Println("Vault not found.")
		return
	}
	receipt := SettlementReceipt{
		VaultID:    v.VaultID,
		MarketID:   v.MarketID,
		PayoutTxID: v.PayoutTxID,
		Status:     v.Status,
		SettledAt:  time.Now().Unix(),
	}
	out, _ := json.MarshalIndent(receipt, "", "  ")
	path := filepath.Join(c.dataDir, fmt.Sprintf("receipt_%s.json", shortID(v.VaultID, 12)))
	if err := os.WriteFile(path, out, 0600); err != nil {
		fmt.Printf("Export failed: %v\n", err)
		return
	}
	fmt.Printf("Receipt exported to %s\n", path)
}

func (c *PredictionClient) cliRecoveryBundle(reader *bufio.Reader) {
	fmt.Print("1=Export, 2=Import: ")
	op, _ := reader.ReadString('\n')
	op = strings.TrimSpace(op)
	fmt.Print("Bundle file path: ")
	p, _ := reader.ReadString('\n')
	p = strings.TrimSpace(p)
	fmt.Print("Bundle password: ")
	pw, _ := reader.ReadString('\n')
	pw = strings.TrimSpace(pw)

	if op == "1" {
		if err := ExportRecoveryBundle(p, pw, c.identity); err != nil {
			fmt.Printf("Export failed: %v\n", err)
			return
		}
		fmt.Println("Recovery bundle exported.")
	} else if op == "2" {
		restored, err := ImportRecoveryBundle(p, pw)
		if err != nil {
			fmt.Printf("Import failed: %v\n", err)
			return
		}
		c.identity = restored
		_ = SaveIdentity(c.dataDir, c.identity, c.password)
		fmt.Println("Recovery bundle imported and saved.")
	}
}

// =============================================================================
// 10. ENTRYPOINT
// =============================================================================

func main() {
	apiAddr := flag.String("api-addr", "", "Optional local HTTP JSON API listen address (e.g. 127.0.0.1:8080)")
	flag.Parse()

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

	var id *PersistedIdentity
	var err error
	idPath := filepath.Join(dataDir, "identity.enc")
	if _, statErr := os.Stat(idPath); statErr == nil {
		id, err = LoadIdentity(dataDir, password)
		if err != nil {
			log.Fatalf("Failed to load identity: %v", err)
		}
	} else {
		fmt.Print("Monero payout address: ")
		payoutAddr, _ := reader.ReadString('\n')
		id, err = CreateNewIdentity(payoutAddr)
		if err != nil {
			log.Fatalf("Failed to create identity: %v", err)
		}
	}

	if envPeers := os.Getenv("I2P_BOOTSTRAP_PEERS"); envPeers != "" {
		for _, p := range strings.Split(envPeers, ",") {
			if isValidI2PAddress(p) {
				id.KnownPeers = append(id.KnownPeers, strings.TrimSpace(p))
			}
		}
		id.KnownPeers = deduplicateStrings(id.KnownPeers)
	}

	samAddr := os.Getenv("I2P_SAM_ADDR")
	if samAddr == "" {
		samAddr = DefaultSAMAddr
	}
	var netw NetworkTransport
	i2pNet, err := NewI2PNetwork(samAddr, id.I2PKeysBase64)
	if err != nil {
		log.Printf("I2P unavailable (%v); running in offline mode.", err)
	} else {
		netw = i2pNet
		id.I2PAddress = i2pNet.MyAddress()
		if k, kErr := i2pNet.ExportKeysBase64(); kErr == nil {
			id.I2PKeysBase64 = k
		}
	}
	_ = SaveIdentity(dataDir, id, password)

	walletURL := os.Getenv("XMR_WALLET_RPC")
	if walletURL == "" {
		walletURL = DefaultWalletRPCAddr
	}
	daemonURL := os.Getenv("XMR_DAEMON_RPC")
	if daemonURL == "" {
		daemonURL = DefaultDaemonRPCAddr
	}
	monero := NewMoneroClient(
		walletURL,
		daemonURL,
		os.Getenv("XMR_RPC_USER"),
		os.Getenv("XMR_RPC_PASS"),
		os.Getenv("XMR_WALLET_PASS"),
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := NewPredictionClient(id, netw, monero, dataDir, password)
	client.Run(ctx, *apiAddr)

	if netw != nil {
		_ = netw.Close()
	}
	_ = SaveIdentity(dataDir, id, password)
}
	
		
