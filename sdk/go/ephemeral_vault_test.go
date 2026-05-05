package ephemeralvault

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateAndConsume(t *testing.T) {
	v := NewVault()
	res, err := v.CreatePayload("tenant-1", "secret-data", 60, true)
	if err != nil { t.Fatal(err) }

	out, err := v.ConsumePayload(res["payload_id"].(string), res["access_token"].(string))
	if err != nil { t.Fatal(err) }
	if out["plaintext"] != "secret-data" {
		t.Fatalf("expected 'secret-data', got %v", out["plaintext"])
	}
}

func TestOneTimeReadBurnsAfterConsume(t *testing.T) {
	v := NewVault()
	res, _ := v.CreatePayload("t1", "once", 60, true)
	pid, tok := res["payload_id"].(string), res["access_token"].(string)
	v.ConsumePayload(pid, tok)

	_, err := v.ConsumePayload(pid, tok)
	if err == nil { t.Fatal("expected error on second consume") }
	ve, ok := err.(*VaultError)
	if !ok || ve.Code != ErrBurned { t.Fatalf("expected ErrBurned, got %v", err) }
}

func TestWrongTokenRejected(t *testing.T) {
	v := NewVault()
	res, _ := v.CreatePayload("t1", "data", 60, true)
	_, err := v.ConsumePayload(res["payload_id"].(string), "bad-token")
	if err == nil { t.Fatal("expected error") }
	ve := err.(*VaultError)
	if ve.Code != ErrInvalidToken { t.Fatalf("expected ErrInvalidToken, got %v", ve.Code) }
}

func TestRevoke(t *testing.T) {
	v := NewVault()
	res, _ := v.CreatePayload("t1", "data", 60, false)
	pid, tok := res["payload_id"].(string), res["access_token"].(string)
	v.RevokePayload(pid, "test")
	_, err := v.ConsumePayload(pid, tok)
	if err == nil { t.Fatal("expected error after revoke") }
	ve := err.(*VaultError)
	if ve.Code != ErrRevoked { t.Fatalf("expected ErrRevoked, got %v", ve.Code) }
}

func TestKillSwitch(t *testing.T) {
	v := NewVault()
	v.ActivateKillSwitch()
	_, err := v.CreatePayload("t1", "data", 60, true)
	if err == nil { t.Fatal("expected error with kill switch on") }
	ve := err.(*VaultError)
	if ve.Code != ErrKillSwitch { t.Fatalf("expected ErrKillSwitch, got %v", ve.Code) }
}

func TestAuditChain(t *testing.T) {
	v := NewVault()
	res, _ := v.CreatePayload("t1", "data", 60, true)
	v.ConsumePayload(res["payload_id"].(string), res["access_token"].(string))
	if !v.VerifyAuditChain() { t.Fatal("audit chain verification failed") }
}

func TestBurnAllForIncident(t *testing.T) {
	v := NewVault()
	v.CreatePayload("t1", "a", 60, false)
	v.CreatePayload("t1", "b", 60, false)
	burned := v.BurnAllForIncident("test-incident")
	if len(burned) != 2 { t.Fatalf("expected 2 burned, got %d", len(burned)) }
}

func TestMLKEMStrictModeFailsWithoutBackend(t *testing.T) {
	v := NewVault()
	v.crypto.SetKEMMode("ml-kem-strict")
	v.crypto.SetMLKEMAvailability(false)

	_, err := v.CreatePayload("tenant-1", "data", 60, true)
	if err == nil {
		t.Fatal("expected strict mode failure without ML-KEM backend")
	}
	ve, ok := err.(*VaultError)
	if !ok || ve.Code != ErrKEMPolicy {
		t.Fatalf("expected ErrKEMPolicy, got %v", err)
	}
}

func TestMLKEMStrictModePassesWithBackend(t *testing.T) {
	v := NewVault()
	v.crypto.SetKEMMode("ml-kem-strict")

	res, err := v.CreatePayload("tenant-1", "data", 60, true)
	if err != nil {
		t.Fatalf("expected success with ML-KEM backend enabled, got %v", err)
	}
	if res["payload_id"] == "" {
		t.Fatal("expected payload_id")
	}
}

func TestHybridWrapUnwrapRoundtrip(t *testing.T) {
	v := NewVault()

	dek, err := v.crypto.CreateDEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := v.crypto.WrapDEK(dek)
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, err := v.crypto.UnwrapDEK(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(unwrapped, dek) {
		t.Fatal("hybrid unwrap did not match original DEK")
	}
}

func TestFortressAdapterRoundtrip(t *testing.T) {
	v := NewVault()
	adapter := NewAbirGuardEphemeralAdapter(v)

	res, err := adapter.SealFinancialData("tenant-1", map[string]interface{}{"account": "1234", "amount": 999}, 60, true)
	if err != nil {
		t.Fatal(err)
	}

	out, err := adapter.ConsumeFinancialData(res["payload_id"].(string), res["access_token"].(string))
	if err != nil {
		t.Fatal(err)
	}

	data := out["data"].(map[string]interface{})
	if data["account"] != "1234" {
		t.Fatalf("expected account=1234, got %v", data["account"])
	}
	if out["fortress"] != true {
		t.Fatalf("expected fortress=true, got %v", out["fortress"])
	}
}

func TestFortressAdapterIncidentBurn(t *testing.T) {
	v := NewVault()
	adapter := NewAbirGuardEphemeralAdapter(v)

	adapter.SealFinancialData("tenant-1", map[string]interface{}{"tx": "a"}, 60, false)
	adapter.SealFinancialData("tenant-1", map[string]interface{}{"tx": "b"}, 60, false)

	result := adapter.TriggerIncidentBurn("test-incident")
	if result["burned_count"].(int) != 2 {
		t.Fatalf("expected burned_count=2, got %v", result["burned_count"])
	}
}

func TestFortressConformanceVectors(t *testing.T) {
	type vector struct {
		ID          string                 `json:"id"`
		TenantID    string                 `json:"tenant_id"`
		Payload     map[string]interface{} `json:"payload"`
		TTLSeconds  int64                  `json:"ttl_seconds"`
		OneTimeRead bool                   `json:"one_time_read"`
	}
	type fixture struct {
		Vectors []vector `json:"vectors"`
	}

	fixturePath := filepath.Clean("../../conformance/fixtures/fortress_vectors.json")
	b, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}

	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}

	for _, vec := range f.Vectors {
		v := NewVault()
		adapter := NewAbirGuardEphemeralAdapter(v)
		sealed, err := adapter.SealFinancialData(vec.TenantID, vec.Payload, vec.TTLSeconds, vec.OneTimeRead)
		if err != nil {
			t.Fatal(err)
		}
		out, err := adapter.ConsumeFinancialData(sealed["payload_id"].(string), sealed["access_token"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if out["fortress"] != true {
			t.Fatalf("vector %s fortress=false", vec.ID)
		}
	}
}
