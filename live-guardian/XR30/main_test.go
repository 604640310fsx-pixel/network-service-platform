package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"
)

type v21VectorFile struct {
	V21Primary struct {
		Env             string `json:"env"`
		ReceiverID      string `json:"receiver_id"`
		AccountID       int    `json:"account_id"`
		DeliveryID      string `json:"delivery_id"`
		Generation      int    `json:"generation"`
		DeviceID        string `json:"device_id"`
		ClientID        string `json:"client_id"`
		KeyVersion      int    `json:"key_version"`
		DevicePrivB64   string `json:"device_priv_b64"`
		DevicePubB64    string `json:"device_pub_b64"`
		FnOSPubB64      string `json:"fnos_pub_b64"`
		ContextLenBytes int    `json:"context_len_bytes"`
		ContextSHA256   string `json:"context_sha256_hex"`
		KReqHex         string `json:"k_req_hex"`
		KRespHex        string `json:"k_resp_hex"`
		SampleRequest   struct {
			Path           string `json:"path"`
			TS             string `json:"ts"`
			Nonce          string `json:"nonce"`
			BodyUTF8       string `json:"body_utf8"`
			ExpectedSigHex string `json:"expected_sig_hex"`
		} `json:"sample_request"`
		SampleResponse struct {
			Path               string `json:"path"`
			ReqNonce           string `json:"req_nonce"`
			HTTPStatus         int    `json:"http_status"`
			RespTS             string `json:"resp_ts"`
			BodyUTF8           string `json:"body_utf8"`
			ExpectedRespSigHex string `json:"expected_resp_sig_hex"`
		} `json:"sample_response"`
	} `json:"v21_primary"`
	LowOrderPubHexes []string `json:"low_order_pub_hexes"`
}

func TestV21SharedVectorsAndLowOrderRejection(t *testing.T) {
	if err := runV21CryptoSelfTest(); err != nil {
		t.Fatalf("runV21CryptoSelfTest failed: %v", err)
	}
	raw, err := os.ReadFile("v21_test_vectors.json")
	if err != nil {
		t.Fatalf("read v21_test_vectors.json: %v", err)
	}
	var vf v21VectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal v21_test_vectors.json: %v", err)
	}
	vp := vf.V21Primary
	devPriv, err := decodeX25519Key32(vp.DevicePrivB64, "device_priv")
	if err != nil {
		t.Fatalf("decode device priv: %v", err)
	}
	devPub, err := decodeX25519Key32(vp.DevicePubB64, "device_pub")
	if err != nil {
		t.Fatalf("decode device pub: %v", err)
	}
	fnosPub, err := decodeX25519Key32(vp.FnOSPubB64, "fnos_pub")
	if err != nil {
		t.Fatalf("decode fnos pub: %v", err)
	}

	kReq, kResp, ctxBytes, err := deriveWorkerKeysV21(
		devPriv, devPub, fnosPub,
		vp.Env, vp.ReceiverID, vp.AccountID, vp.DeliveryID, vp.Generation,
		vp.DeviceID, vp.ClientID, vp.KeyVersion,
	)
	if err != nil {
		t.Fatalf("deriveWorkerKeysV21: %v", err)
	}
	if len(ctxBytes) != vp.ContextLenBytes {
		t.Fatalf("context len mismatch: got %d want %d", len(ctxBytes), vp.ContextLenBytes)
	}
	ctxSum := sha256.Sum256(ctxBytes)
	if hex.EncodeToString(ctxSum[:]) != vp.ContextSHA256 {
		t.Fatalf("context sha256 mismatch: got %x want %s", ctxSum, vp.ContextSHA256)
	}
	if hex.EncodeToString(kReq) != vp.KReqHex {
		t.Fatalf("k_req mismatch: got %x want %s", kReq, vp.KReqHex)
	}
	if hex.EncodeToString(kResp) != vp.KRespHex {
		t.Fatalf("k_resp mismatch: got %x want %s", kResp, vp.KRespHex)
	}

	// Verify sample request & response signatures match Python vectors bit-for-bit
	reqSum := sha256.Sum256([]byte(vp.SampleRequest.BodyUTF8))
	reqCanon := fmt.Sprintf("POST\n%s\n%s\n%s\n%s\n%s\n%s",
		vp.SampleRequest.Path, vp.SampleRequest.TS, vp.SampleRequest.Nonce,
		vp.ClientID, vp.DeviceID, hex.EncodeToString(reqSum[:]))
	macReq := hmac.New(sha256.New, kReq)
	macReq.Write([]byte(reqCanon))
	if got := hex.EncodeToString(macReq.Sum(nil)); got != vp.SampleRequest.ExpectedSigHex {
		t.Fatalf("sample request sig mismatch: got %s want %s", got, vp.SampleRequest.ExpectedSigHex)
	}

	cfg := &WorkerConfig{
		ClientID:   vp.ClientID,
		DeviceID:   vp.DeviceID,
		OrderScope: OrderScope{AccountID: vp.AccountID, DeliveryID: vp.DeliveryID, Generation: vp.Generation},
	}
	authKeys := &workerAuthKeys{
		authMode:      authModeV21,
		reqKey:        kReq,
		respKey:       kResp,
		keyVersion:    vp.KeyVersion,
		verifyRespSig: true,
	}
	respTsInt, _ := strconv.ParseInt(vp.SampleResponse.RespTS, 10, 64)
	if err := verifyWorkerResponseSigV21(
		cfg, authKeys,
		vp.SampleResponse.Path, vp.SampleResponse.ReqNonce,
		vp.SampleResponse.HTTPStatus, vp.SampleResponse.RespTS,
		vp.SampleResponse.ExpectedRespSigHex,
		[]byte(vp.SampleResponse.BodyUTF8),
		time.Unix(respTsInt, 0),
	); err != nil {
		t.Fatalf("sample response sig verification failed: %v", err)
	}

	// Low-order & invalid-length public keys must be rejected
	for _, badHex := range vf.LowOrderPubHexes {
		badB, _ := hex.DecodeString(badHex)
		if _, err := x25519SharedSecretStrict(devPriv, badB); err == nil {
			t.Fatalf("low-order pubkey %s unexpectedly accepted", badHex)
		}
	}
	if _, err := x25519SharedSecretStrict(devPriv, make([]byte, 31)); err == nil {
		t.Fatalf("31-byte pubkey unexpectedly accepted")
	}
}

func TestEndpointValidationLoopbackDefaultOff(t *testing.T) {
	if _, err := validateFnOSEndpoint("http://127.0.0.1:28462", false); err == nil {
		t.Fatalf("loopback must be rejected when allowLoopbackTest=false")
	}
	if _, err := validateFnOSEndpoint("http://100.64.0.10:28463", false); err == nil {
		t.Fatalf("non-28462 tailnet port must be rejected")
	}
	if got, err := validateFnOSEndpoint("http://100.64.0.10:28462", false); err != nil || got != "http://100.64.0.10:28462" {
		t.Fatalf("valid tailnet endpoint rejected: %v", err)
	}
	if got, err := validateFnOSEndpoint("http://127.0.0.1:39999", true); err != nil || got != "http://127.0.0.1:39999" {
		t.Fatalf("explicit offline loopback test endpoint rejected: %v", err)
	}
}

func TestBidirectionalResponseAuthAndNoDowngrade(t *testing.T) {
	kReq := sha256.Sum256([]byte("test-req-key"))
	kResp := sha256.Sum256([]byte("test-resp-key"))
	cfg := &WorkerConfig{
		ClientID:   "xr30_acct_5201",
		DeviceID:   "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		OrderScope: OrderScope{AccountID: 5201, DeliveryID: "11111111-2222-4333-8444-555555555555", Generation: 1},
	}
	keys := &workerAuthKeys{
		authMode:      authModeV21,
		reqKey:        kReq[:],
		respKey:       kResp[:],
		keyVersion:    1,
		verifyRespSig: true,
	}

	mode := "valid"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.Header.Get("X-NSP-Worker-Nonce")
		if r.Header.Get("X-NSP-Worker-Key-Ver") != "1" {
			t.Errorf("missing key version header")
		}
		body := []byte(`{"ok":true,"action":"noop"}`)
		tsStr := strconv.FormatInt(time.Now().Unix(), 10)
		signBody := body
		signNonce := nonce
		if mode == "tampered_body" {
			signBody = []byte(`{"ok":true,"action":"run_speedtest"}`)
		} else if mode == "replayed_nonce" {
			signNonce = "deadbeefdeadbeefdeadbeefdeadbeef"
		}
		if mode != "unsigned_downgrade" {
			bSum := sha256.Sum256(signBody)
			canon := fmt.Sprintf("RESP\n%s\n%s\n%d\n%s\n%s\n%s\n%d\n%d\n%s",
				r.URL.Path, signNonce, 200, tsStr, cfg.ClientID, cfg.DeviceID,
				cfg.OrderScope.Generation, keys.keyVersion, hex.EncodeToString(bSum[:]))
			mac := hmac.New(sha256.New, kResp[:])
			mac.Write([]byte(canon))
			w.Header().Set("X-NSP-Worker-Resp-TS", tsStr)
			w.Header().Set("X-NSP-Worker-Resp-Sig", hex.EncodeToString(mac.Sum(nil)))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	cfg.FnOSEndpoint = srv.URL
	cli := newHTTPClient()
	var pr PollResponse

	mode = "valid"
	if err := signedPostJSON(context.Background(), cli, cfg, keys, "/v1/xr30-speedtest/poll", map[string]any{"ok": true}, &pr); err != nil {
		t.Fatalf("valid signed response rejected: %v", err)
	}
	for _, badMode := range []string{"unsigned_downgrade", "tampered_body", "replayed_nonce"} {
		mode = badMode
		if err := signedPostJSON(context.Background(), cli, cfg, keys, "/v1/xr30-speedtest/poll", map[string]any{"ok": true}, &pr); err == nil {
			t.Fatalf("mode %s unexpectedly accepted", badMode)
		}
	}
}
