// Package ephemeralvault implements a self-destructing financial data vault.
//
// Phases 3 + 4 + 5:
//   - Phase 3: AES-256-GCM envelope encryption, per-payload DEK, KEM hook
//   - Phase 4: TTL decay, one-time-read, auto-burn, expiry sweep, kill switch
//   - Phase 5: abir-guard integration helpers
package ephemeralvault

import (
	"crypto/ecdh"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"io"
	"sync"
	"time"
)

// ------------------------------------------------------------------ Phase 5: fortress adapter

type FortressEnvelope struct {
	Mode            string                 `json:"mode"`
	FortressVersion string                 `json:"fortress_version"`
	IssuedAt        int64                  `json:"issued_at"`
	OuterPolicy     map[string]interface{} `json:"outer_policy"`
	Inner           interface{}            `json:"inner"`
}

type AbirGuardEphemeralAdapter struct {
	vault *EphemeralVault
}

func NewAbirGuardEphemeralAdapter(v *EphemeralVault) *AbirGuardEphemeralAdapter {
	return &AbirGuardEphemeralAdapter{vault: v}
}

func (a *AbirGuardEphemeralAdapter) SealFinancialData(tenantID string, financialJSON map[string]interface{}, ttlSecs int64, oneTimeRead bool) (map[string]interface{}, error) {
	envelope := FortressEnvelope{
		Mode:            "fortress-pattern",
		FortressVersion: "1.0",
		IssuedAt:        time.Now().Unix(),
		OuterPolicy: map[string]interface{}{
			"ttl_seconds":   ttlSecs,
			"one_time_read": oneTimeRead,
		},
		Inner: financialJSON,
	}

	b, err := json.Marshal(envelope)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}

	return a.vault.CreatePayload(tenantID, string(b), ttlSecs, oneTimeRead)
}

func (a *AbirGuardEphemeralAdapter) ConsumeFinancialData(payloadID, accessToken string) (map[string]interface{}, error) {
	res, err := a.vault.ConsumePayload(payloadID, accessToken)
	if err != nil {
		return nil, err
	}

	var payload FortressEnvelope
	if err := json.Unmarshal([]byte(res["plaintext"].(string)), &payload); err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}

	return map[string]interface{}{
		"payload_id": payloadID,
		"data":       payload.Inner,
		"fortress":   a.VerifyFortressPayload(payload),
	}, nil
}

func (a *AbirGuardEphemeralAdapter) TriggerIncidentBurn(reason string) map[string]interface{} {
	burned := a.vault.BurnAllForIncident(reason)
	return map[string]interface{}{"burned_count": len(burned), "reason": reason, "ts": time.Now().Unix()}
}

func (a *AbirGuardEphemeralAdapter) VerifyFortressPayload(payload FortressEnvelope) bool {
	if payload.Mode != "fortress-pattern" || payload.FortressVersion == "" {
		return false
	}
	if payload.OuterPolicy == nil {
		return false
	}
	_, hasTTL := payload.OuterPolicy["ttl_seconds"]
	_, hasOneTime := payload.OuterPolicy["one_time_read"]
	return hasTTL && hasOneTime
}

// ------------------------------------------------------------------ error codes

type ErrorCode string

const (
	ErrNotFound        ErrorCode = "NOT_FOUND"
	ErrExpired         ErrorCode = "EXPIRED"
	ErrBurned          ErrorCode = "BURNED"
	ErrRevoked         ErrorCode = "REVOKED"
	ErrAlreadyConsumed ErrorCode = "ALREADY_CONSUMED"
	ErrInvalidToken    ErrorCode = "INVALID_TOKEN"
	ErrKEMPolicy       ErrorCode = "KEM_POLICY_VIOLATION"
	ErrKillSwitch      ErrorCode = "KILL_SWITCH_ACTIVE"
	ErrCrypto          ErrorCode = "CRYPTO_ERROR"
)

// VaultError is the typed error returned by all vault operations.
type VaultError struct {
	Code    ErrorCode
	Message string
}

func (e *VaultError) Error() string { return fmt.Sprintf("VaultError(%s): %s", e.Code, e.Message) }

func vaultErr(code ErrorCode, msg string) *VaultError { return &VaultError{Code: code, Message: msg} }

// ------------------------------------------------------------------ Phase 3: crypto types

// EncryptedPayload holds an AES-256-GCM ciphertext blob.
type EncryptedPayload struct {
	IV         []byte `json:"iv"`
	Ciphertext []byte `json:"ciphertext"`
	Tag        []byte `json:"tag"`
}

// WrappedDEK is a DEK wrapped under the master key.
type WrappedDEK struct {
	IV           []byte `json:"iv"`
	EncryptedDEK []byte `json:"encrypted_dek"`
	Tag          []byte `json:"tag"`
	EphemeralClassicalPub []byte `json:"ephemeral_classical_pub"`
	PQCiphertext []byte `json:"pq_ciphertext"`
	PQSignature  []byte `json:"pq_signature"`
	MLDSAPublicKey []byte `json:"mldsa_public_key"`
	KEMMode      string `json:"kem_mode"`
	ActiveKEM    string `json:"active_kem"`
	Burned       bool   `json:"burned"`
}

// KEMMetadata describes the active KEM configuration.
type KEMMetadata struct {
	Mode            string `json:"mode"`
	ActiveKEM       string `json:"active_kem"`
	PQCProvider     string `json:"pqc_provider"`
	FallbackAllowed bool   `json:"fallback_allowed"`
}

// ------------------------------------------------------------------ Phase 3: CryptoProvider

// CryptoProvider handles DEK generation, wrap/unwrap/burn, and payload encryption.
type CryptoProvider struct {
	masterKey              [32]byte
	KEMMode                string
	AllowPlaceholderFallback bool
	mlKEMAvailable         bool
	mlDSAAvailable         bool
	classicalCurve         ecdh.Curve
	classicalPriv          *ecdh.PrivateKey
	classicalPub           *ecdh.PublicKey
	kemScheme              kem.Scheme
	kemPublicKey           kem.PublicKey
	kemPrivateKey          kem.PrivateKey
	signScheme             sign.Scheme
	signPublicKey          sign.PublicKey
	signPrivateKey         sign.PrivateKey
}

func newCryptoProvider() *CryptoProvider {
	cp := &CryptoProvider{
		KEMMode:                "hybrid-ready",
		AllowPlaceholderFallback: false,
		mlKEMAvailable:         true,
		mlDSAAvailable:         true,
		classicalCurve:         ecdh.X25519(),
		kemScheme:              mlkem1024.Scheme(),
		signScheme:             mldsa87.Scheme(),
	}
	priv, err := cp.classicalCurve.GenerateKey(rand.Reader)
	if err != nil {
		panic("failed to generate classical keypair: " + err.Error())
	}
	cp.classicalPriv = priv
	cp.classicalPub = priv.PublicKey()

	kemPub, kemPriv, err := cp.kemScheme.GenerateKeyPair()
	if err != nil {
		panic("failed to generate ML-KEM keypair: " + err.Error())
	}
	cp.kemPublicKey = kemPub
	cp.kemPrivateKey = kemPriv

	sigPub, sigPriv, err := cp.signScheme.GenerateKey()
	if err != nil {
		panic("failed to generate ML-DSA keypair: " + err.Error())
	}
	cp.signPublicKey = sigPub
	cp.signPrivateKey = sigPriv

	if _, err := io.ReadFull(rand.Reader, cp.masterKey[:]); err != nil {
		panic("failed to generate master key: " + err.Error())
	}
	return cp
}

func (cp *CryptoProvider) SetKEMMode(mode string) {
	cp.KEMMode = mode
}

func (cp *CryptoProvider) SetMLKEMAvailability(available bool) {
	cp.mlKEMAvailable = available
}

func (cp *CryptoProvider) SetMLDSAAvailability(available bool) {
	cp.mlDSAAvailable = available
}

func (cp *CryptoProvider) deriveHybridWrappingKey(classicalShared, pqShared, context []byte) []byte {
	h := sha256.New()
	h.Write([]byte("abir-ephemeral-vault-hybrid-wrap-v1"))
	h.Write(context)
	h.Write(classicalShared)
	if len(pqShared) > 0 {
		h.Write(pqShared)
	}
	return h.Sum(nil)
}

func (cp *CryptoProvider) KEMMetadata() KEMMetadata {
	active := "unavailable"
	pqc := "unavailable"
	if cp.mlKEMAvailable && cp.mlDSAAvailable {
		active, pqc = "ml-kem", "native-ml-kem-ml-dsa"
	}
	return KEMMetadata{Mode: cp.KEMMode, ActiveKEM: active, PQCProvider: pqc, FallbackAllowed: cp.AllowPlaceholderFallback}
}

func (cp *CryptoProvider) enforceKEMPolicy() error {
	if !cp.mlKEMAvailable {
		return vaultErr(ErrKEMPolicy, "ML-KEM backend is mandatory but unavailable")
	}
	if !cp.mlDSAAvailable {
		return vaultErr(ErrKEMPolicy, "ML-DSA backend is mandatory but unavailable")
	}
	if !cp.AllowPlaceholderFallback && !cp.mlKEMAvailable {
		return vaultErr(ErrKEMPolicy, "placeholder fallback disabled and ML-KEM unavailable")
	}
	return nil
}

func (cp *CryptoProvider) buildWrappedBinding(iv, encryptedDEK, tag, ephPub, pqCiphertext []byte) []byte {
	binding := make([]byte, 0, len(iv)+len(encryptedDEK)+len(tag)+len(ephPub)+len(pqCiphertext)+len(cp.KEMMode)+5)
	binding = append(binding, iv...)
	binding = append(binding, '|')
	binding = append(binding, encryptedDEK...)
	binding = append(binding, '|')
	binding = append(binding, tag...)
	binding = append(binding, '|')
	binding = append(binding, ephPub...)
	binding = append(binding, '|')
	binding = append(binding, pqCiphertext...)
	binding = append(binding, '|')
	binding = append(binding, []byte(cp.KEMMode)...)
	return binding
}

func (cp *CryptoProvider) CreateDEK() ([]byte, error) {
	dek := make([]byte, 32)
	_, err := io.ReadFull(rand.Reader, dek)
	return dek, err
}

func BurnDEK(dek []byte) {
	for i := range dek {
		dek[i] = 0
	}
}

func (cp *CryptoProvider) WrapDEK(dek []byte) (*WrappedDEK, error) {
	if err := cp.enforceKEMPolicy(); err != nil {
		return nil, err
	}
	ephPriv, err := cp.classicalCurve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	classicalShared, err := ephPriv.ECDH(cp.classicalPub)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	ephPub := ephPriv.PublicKey().Bytes()

	pqCiphertext, pqShared, err := cp.kemScheme.Encapsulate(cp.kemPublicKey)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	if len(pqShared) == 0 {
		return nil, vaultErr(ErrKEMPolicy, "ML-KEM shared secret is required")
	}
	context := append(append([]byte{}, ephPub...), pqCiphertext...)
	wrappingKey := cp.deriveHybridWrappingKey(classicalShared, pqShared, context)

	iv := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	ctAndTag := gcm.Seal(nil, iv, dek, nil)
	ct, tag := ctAndTag[:len(ctAndTag)-16], ctAndTag[len(ctAndTag)-16:]
	binding := cp.buildWrappedBinding(iv, ct, tag, ephPub, pqCiphertext)
	signature := cp.signScheme.Sign(cp.signPrivateKey, binding, nil)
	pkRaw, err := cp.signPublicKey.MarshalBinary()
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}

	meta := cp.KEMMetadata()
	return &WrappedDEK{
		IV: iv, EncryptedDEK: ct, Tag: tag,
		EphemeralClassicalPub: ephPub,
		PQCiphertext: pqCiphertext,
		PQSignature: signature,
		MLDSAPublicKey: pkRaw,
		KEMMode: meta.Mode, ActiveKEM: meta.ActiveKEM,
	}, nil
}

func (cp *CryptoProvider) UnwrapDEK(w *WrappedDEK) ([]byte, error) {
	if w.Burned {
		return nil, vaultErr(ErrCrypto, "attempted to unwrap burned DEK")
	}
	if len(w.EphemeralClassicalPub) == 0 {
		return nil, vaultErr(ErrKEMPolicy, "wrapped DEK missing classical ephemeral key")
	}

	ephPub, err := cp.classicalCurve.NewPublicKey(w.EphemeralClassicalPub)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	classicalShared, err := cp.classicalPriv.ECDH(ephPub)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}

	if len(w.PQCiphertext) == 0 {
		return nil, vaultErr(ErrKEMPolicy, "wrapped payload missing ML-KEM ciphertext")
	}
	binding := cp.buildWrappedBinding(w.IV, w.EncryptedDEK, w.Tag, w.EphemeralClassicalPub, w.PQCiphertext)
	pkRaw := w.MLDSAPublicKey
	if len(pkRaw) == 0 {
		var errPk error
		pkRaw, errPk = cp.signPublicKey.MarshalBinary()
		if errPk != nil {
			return nil, vaultErr(ErrCrypto, errPk.Error())
		}
	}
	verifyPk, err := cp.signScheme.UnmarshalBinaryPublicKey(pkRaw)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	if !cp.signScheme.Verify(verifyPk, binding, w.PQSignature, nil) {
		return nil, vaultErr(ErrKEMPolicy, "ML-DSA signature verification failed for wrapped DEK")
	}

	pqShared, err := cp.kemScheme.Decapsulate(cp.kemPrivateKey, w.PQCiphertext)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	if len(pqShared) == 0 {
		return nil, vaultErr(ErrKEMPolicy, "ML-KEM shared secret is required")
	}
	context := append(append([]byte{}, w.EphemeralClassicalPub...), w.PQCiphertext...)
	wrappingKey := cp.deriveHybridWrappingKey(classicalShared, pqShared, context)

	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	ctAndTag := append(w.EncryptedDEK, w.Tag...)
	plaintext, err := gcm.Open(nil, w.IV, ctAndTag, nil)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	return plaintext, nil
}

func BurnWrappedDEK(w *WrappedDEK) {
	for i := range w.IV          { w.IV[i] = 0 }
	for i := range w.EncryptedDEK { w.EncryptedDEK[i] = 0 }
	for i := range w.Tag          { w.Tag[i] = 0 }
	for i := range w.EphemeralClassicalPub { w.EphemeralClassicalPub[i] = 0 }
	for i := range w.PQCiphertext { w.PQCiphertext[i] = 0 }
	for i := range w.PQSignature { w.PQSignature[i] = 0 }
	for i := range w.MLDSAPublicKey { w.MLDSAPublicKey[i] = 0 }
	w.Burned = true
}

func (cp *CryptoProvider) EncryptPayload(plaintext, dek, aad []byte) (*EncryptedPayload, error) {
	iv := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	block, _ := aes.NewCipher(dek)
	gcm, _ := cipher.NewGCM(block)
	ctAndTag := gcm.Seal(nil, iv, plaintext, aad)
	ct, tag := ctAndTag[:len(ctAndTag)-16], ctAndTag[len(ctAndTag)-16:]
	return &EncryptedPayload{IV: iv, Ciphertext: ct, Tag: tag}, nil
}

func (cp *CryptoProvider) DecryptPayload(enc *EncryptedPayload, dek, aad []byte) ([]byte, error) {
	block, _ := aes.NewCipher(dek)
	gcm, _ := cipher.NewGCM(block)
	ctAndTag := append(enc.Ciphertext, enc.Tag...)
	plaintext, err := gcm.Open(nil, enc.IV, ctAndTag, aad)
	if err != nil {
		return nil, vaultErr(ErrCrypto, err.Error())
	}
	return plaintext, nil
}

// ------------------------------------------------------------------ Phase 4: record

type payloadRecord struct {
	PayloadID    string            `json:"payload_id"`
	TenantID     string            `json:"tenant_id"`
	State        string            `json:"state"` // sealed|consumed|burned|revoked|expired
	CreatedAt    int64             `json:"created_at"`
	ExpiresAt    int64             `json:"expires_at"`
	ConsumedAt   int64             `json:"consumed_at,omitempty"`
	BurnedAt     int64             `json:"burned_at,omitempty"`
	OneTimeRead  bool              `json:"one_time_read"`
	TokenHash    string            `json:"token_hash"`
	WrappedDEK   *WrappedDEK       `json:"wrapped_dek"`
	Encrypted    *EncryptedPayload `json:"encrypted"`
	Tombstone    map[string]string `json:"tombstone,omitempty"`
}

var terminalStates = map[string]bool{"burned": true, "revoked": true, "expired": true}

// ------------------------------------------------------------------ Phase 4: audit

type AuditEntry struct {
	Seq       int64           `json:"seq"`
	PayloadID string          `json:"payload_id"`
	Event     string          `json:"event"`
	TS        int64           `json:"ts"`
	Data      json.RawMessage `json:"data"`
	Hash      string          `json:"hash"`
}

// ------------------------------------------------------------------ EphemeralVault

// EphemeralVault is the main vault — phases 3, 4, and 5.
type EphemeralVault struct {
	mu            sync.RWMutex
	records       map[string]*payloadRecord
	audit         []AuditEntry
	auditSeq      int64
	crypto        *CryptoProvider
	killSwitch    bool
	clockSkewSecs int64
}

// NewVault creates a new EphemeralVault with a fresh ephemeral master key.
func NewVault() *EphemeralVault {
	return &EphemeralVault{
		records: make(map[string]*payloadRecord),
		crypto:  newCryptoProvider(),
	}
}

// ActivateKillSwitch freezes all vault operations immediately.
func (v *EphemeralVault) ActivateKillSwitch() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.killSwitch = true
	v.appendAudit("*", "kill_switch_activated", nil)
}

func (v *EphemeralVault) assertNotFrozen() error {
	if v.killSwitch {
		return vaultErr(ErrKillSwitch, "kill switch is active")
	}
	return nil
}

// ------------------------------------------------------------------ Phase 3+4: CreatePayload

// CreatePayload seals plaintext into a TTL-bound, one-time-read ephemeral payload.
func (v *EphemeralVault) CreatePayload(tenantID, plaintext string, ttlSecs int64, oneTimeRead bool) (map[string]interface{}, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if err := v.assertNotFrozen(); err != nil { return nil, err }

	payloadID := randomHex(16)
	accessToken := randomHex(32)
	now := time.Now().Unix()
	expiresAt := now + ttlSecs

	dek, err := v.crypto.CreateDEK()
	if err != nil { return nil, vaultErr(ErrCrypto, err.Error()) }

	wrapped, err := v.crypto.WrapDEK(dek)
	if err != nil { return nil, err }

	aad := []byte(fmt.Sprintf("%s:%s:%d", tenantID, payloadID, expiresAt))
	enc, err := v.crypto.EncryptPayload([]byte(plaintext), dek, aad)
	if err != nil { return nil, err }

	BurnDEK(dek)   // Phase 3: key burn

	rec := &payloadRecord{
		PayloadID:   payloadID,
		TenantID:    tenantID,
		State:       "sealed",
		CreatedAt:   now,
		ExpiresAt:   expiresAt,
		OneTimeRead: oneTimeRead,
		TokenHash:   hashToken(accessToken),
		WrappedDEK:  wrapped,
		Encrypted:   enc,
	}
	v.records[payloadID] = rec
	v.appendAudit(payloadID, "created", map[string]interface{}{
		"tenant_id": tenantID, "expires_at": expiresAt, "one_time_read": oneTimeRead,
	})

	meta := v.crypto.KEMMetadata()
	return map[string]interface{}{
		"payload_id":   payloadID,
		"access_token": accessToken,
		"expires_at":   expiresAt,
		"kem_metadata": meta,
	}, nil
}

// ------------------------------------------------------------------ Phase 4: ConsumePayload

// ConsumePayload decrypts and returns the plaintext. Burns payload if one_time_read.
func (v *EphemeralVault) ConsumePayload(payloadID, accessToken string) (map[string]interface{}, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if err := v.assertNotFrozen(); err != nil { return nil, err }

	rec, err := v.mustGet(payloadID)
	if err != nil { return nil, err }
	if err := v.assertReadable(rec, accessToken); err != nil { return nil, err }

	aad := []byte(fmt.Sprintf("%s:%s:%d", rec.TenantID, rec.PayloadID, rec.ExpiresAt))
	dek, err := v.crypto.UnwrapDEK(rec.WrappedDEK)
	if err != nil { return nil, err }

	plaintextBytes, err := v.crypto.DecryptPayload(rec.Encrypted, dek, aad)
	if err != nil { BurnDEK(dek); return nil, err }
	BurnDEK(dek)   // Phase 3: key burn

	rec.ConsumedAt = time.Now().Unix()
	if rec.OneTimeRead {
		rec.State = "consumed"
	}
	v.appendAudit(payloadID, "consumed", map[string]interface{}{"consumed_at": rec.ConsumedAt})

	if rec.OneTimeRead {
		v.burnPayload(payloadID, "one-time-consume")   // Phase 4: auto-burn
	}

	return map[string]interface{}{"payload_id": payloadID, "plaintext": string(plaintextBytes)}, nil
}

// RevokePayload revokes a sealed payload without revealing plaintext.
func (v *EphemeralVault) RevokePayload(payloadID, reason string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	rec, err := v.mustGet(payloadID)
	if err != nil { return err }
	if terminalStates[rec.State] { return nil }

	rec.State = "revoked"
	rec.Tombstone = map[string]string{"reason": reason, "revoked_at": fmt.Sprint(time.Now().Unix())}
	v.appendAudit(payloadID, "revoked", map[string]interface{}{"reason": reason})
	return nil
}

// RunExpirySweep burns all sealed payloads past their TTL. Call from scheduler.
func (v *EphemeralVault) RunExpirySweep() []string {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now().Unix()
	var expired []string
	for pid, rec := range v.records {
		if rec.State == "sealed" && now > rec.ExpiresAt+v.clockSkewSecs {
			rec.State = "expired"
			v.appendAudit(pid, "expired", map[string]interface{}{"expired_at": now})
			v.burnPayload(pid, "ttl-expiry")
			expired = append(expired, pid)
		}
	}
	return expired
}

// BurnAllForIncident burns every active payload (incident response / Phase 5 hook).
func (v *EphemeralVault) BurnAllForIncident(reason string) []string {
	v.mu.Lock()
	defer v.mu.Unlock()

	var burned []string
	for pid, rec := range v.records {
		if !terminalStates[rec.State] {
			v.burnPayload(pid, reason)
			burned = append(burned, pid)
		}
	}
	v.appendAudit("*", "incident_burn", map[string]interface{}{"reason": reason, "count": len(burned)})
	return burned
}

// VerifyAuditChain checks the tamper-evident audit hash chain.
func (v *EphemeralVault) VerifyAuditChain() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()

	prev := "genesis"
	for _, e := range v.audit {
		raw, _ := json.Marshal(map[string]interface{}{
			"seq": e.Seq, "payload_id": e.PayloadID,
			"event": e.Event, "ts": e.TS, "data": e.Data, "prev": prev,
		})
		h := sha256.Sum256(raw)
		if hex.EncodeToString(h[:]) != e.Hash { return false }
		prev = e.Hash
	}
	return true
}

// ------------------------------------------------------------------ helpers

func (v *EphemeralVault) burnPayload(payloadID, reason string) {
	rec := v.records[payloadID]
	if rec == nil || terminalStates[rec.State] { return }

	BurnWrappedDEK(rec.WrappedDEK)
	now := time.Now().Unix()
	rec.State = "burned"
	rec.BurnedAt = now
	rec.Tombstone = map[string]string{"reason": reason, "burned_at": fmt.Sprint(now)}
	v.appendAudit(payloadID, "burned", map[string]interface{}{"reason": reason})
}

func (v *EphemeralVault) mustGet(payloadID string) (*payloadRecord, error) {
	rec := v.records[payloadID]
	if rec == nil { return nil, vaultErr(ErrNotFound, "payload not found: "+payloadID) }
	return rec, nil
}

func (v *EphemeralVault) assertReadable(rec *payloadRecord, token string) error {
	switch rec.State {
	case "burned":   return vaultErr(ErrBurned, "payload burned")
	case "revoked":  return vaultErr(ErrRevoked, "payload revoked")
	case "consumed": return vaultErr(ErrAlreadyConsumed, "payload already consumed")
	}
	if time.Now().Unix() > rec.ExpiresAt+v.clockSkewSecs {
		return vaultErr(ErrExpired, "TTL expired")
	}
	if hashToken(token) != rec.TokenHash {
		return vaultErr(ErrInvalidToken, "invalid access token")
	}
	return nil
}

func (v *EphemeralVault) appendAudit(payloadID, event string, data interface{}) {
	prev := "genesis"
	if len(v.audit) > 0 { prev = v.audit[len(v.audit)-1].Hash }
	v.auditSeq++
	ts := time.Now().UnixMilli()

	dataJSON, _ := json.Marshal(data)
	raw, _ := json.Marshal(map[string]interface{}{
		"seq": v.auditSeq, "payload_id": payloadID,
		"event": event, "ts": ts, "data": data, "prev": prev,
	})
	h := sha256.Sum256(raw)

	v.audit = append(v.audit, AuditEntry{
		Seq: v.auditSeq, PayloadID: payloadID,
		Event: event, TS: ts, Data: dataJSON,
		Hash: hex.EncodeToString(h[:]),
	})
}

// ------------------------------------------------------------------ util

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
