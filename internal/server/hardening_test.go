package server

import (
	"bytes"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"goremote/internal/common"
	"goremote/web"
)

func TestSetupLoopbackRejectsNonLoopbackHost(t *testing.T) {
	t.Parallel()
	srv, r := newSetupTestServer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/setup/password", strings.NewReader(`{"password":"`+setupStrongPwd+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = setupLoopbackAddr
	req.Host = "evil.com:8080"
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("loopback shortcut must reject a non-loopback Host header (DNS rebinding)")
	}
	if !srv.setupMgr.NeedsSetup() {
		t.Fatal("rejected rebinding request must not initialize the server")
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/setup/status", nil)
	req2.RemoteAddr = setupLoopbackAddr
	req2.Host = "evil.com:8080"
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req2)
	if decodeJSON(t, rec2)["loopback"] != false {
		t.Fatalf("status with non-loopback Host must not advertise loopback: %s", rec2.Body.String())
	}
}

func TestRegisterNewClientVerifiedRequiresOwnershipProof(t *testing.T) {
	_, store := newTestConfig(t)
	dm := NewDeviceManager(store, common.NewCryptoManager())
	pub, priv, err := common.GenerateSignKeypair()
	if err != nil {
		t.Fatalf("GenerateSignKeypair: %v", err)
	}
	_, dhPub, err := common.GenerateDHKeypair()
	if err != nil {
		t.Fatalf("GenerateDHKeypair: %v", err)
	}
	pubHex := common.EncodePublicKey(pub)
	dhHex := common.EncodeBytes(dhPub[:])
	ts := time.Now().UnixNano()
	sig := hex.EncodeToString(common.SignDeviceRegistration(priv, pubHex, dhHex, "host", "linux", ts))

	if _, err := dm.RegisterNewClientVerified(pubHex, dhHex, "host", "linux", "10.0.0.1", "", ts, ""); err == nil {
		t.Fatal("unsigned new registration must be rejected")
	}
	id, err := dm.RegisterNewClientVerified(pubHex, dhHex, "host", "linux", "10.0.0.1", "", ts, sig)
	if err != nil {
		t.Fatalf("signed registration failed: %v", err)
	}
	if _, err := dm.RegisterNewClientVerified(pubHex, dhHex, "host", "linux", "10.0.0.1", "", ts, sig); !errors.Is(err, errReauthReplayed) {
		t.Fatalf("replayed registration signature error = %v, want errReauthReplayed", err)
	}

	// 不同 DH 公钥必须用新签名证明；拿旧签名改 DH 必须失败。
	_, dhPub2, err := common.GenerateDHKeypair()
	if err != nil {
		t.Fatalf("GenerateDHKeypair: %v", err)
	}
	dhHex2 := common.EncodeBytes(dhPub2[:])
	if _, err := dm.RegisterNewClientVerified(pubHex, dhHex2, "host", "linux", "10.0.0.1", id, time.Now().UnixNano(), sig); err == nil {
		t.Fatal("tampered DH pubkey with old signature must be rejected")
	}
	ts2 := time.Now().UnixNano()
	sig2 := hex.EncodeToString(common.SignDeviceRegistration(priv, pubHex, dhHex2, "host2", "linux", ts2))
	if id2, err := dm.RegisterNewClientVerified(pubHex, dhHex2, "host2", "linux", "10.0.0.2", id, ts2, sig2); err != nil || id2 != id {
		t.Fatalf("signed pending refresh = (%q, %v), want existing %q", id2, err, id)
	}

	if _, _, _, err := dm.ApproveDevice(id); err != nil {
		t.Fatalf("ApproveDevice: %v", err)
	}
	ts3 := time.Now().UnixNano()
	sig3 := hex.EncodeToString(common.SignDeviceRegistration(priv, pubHex, dhHex2, "host2", "linux", ts3))
	if _, err := dm.RegisterNewClientVerified(pubHex, dhHex2, "host2", "linux", "10.0.0.2", "", ts3, sig3); err == nil {
		t.Fatal("new registration for an already-authorized pubkey must be rejected")
	}
}

func TestReauthReplayCacheRejectsHexCaseVariants(t *testing.T) {
	_, store := newTestConfig(t)
	dm := NewDeviceManager(store, common.NewCryptoManager())
	fx := newReauthFixture(t, dm)
	ts := time.Now().UnixNano()
	sig := signReauth(t, fx.signPriv, fx.id, ts)

	ok, _, err := dm.ReauthClient(fx.id, fx.signPub, fx.dhHex, ts, sig)
	if err != nil || !ok {
		t.Fatalf("first reauth = (%v, %v), want ok", ok, err)
	}
	ok, _, err = dm.ReauthClient(fx.id, fx.signPub, fx.dhHex, ts, strings.ToUpper(sig))
	if err == nil || ok {
		t.Fatal("uppercase hex variant of a replayed signature must be rejected")
	}
	if !errors.Is(err, errReauthReplayed) {
		t.Fatalf("error = %v, want errReauthReplayed", err)
	}
}

func TestStateCryptoRejectsBadNonceLengthAndPlaintextOuterSecrets(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	enc := &EncryptedState{
		Version:    stateEncryptionVersion,
		Algorithm:  stateEncryptionAlg,
		KDF:        stateKDFNone,
		Nonce:      base64.StdEncoding.EncodeToString([]byte("short")),
		Ciphertext: base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	if err := openEncryptedPayload(&ServerState{}, key, enc); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("bad nonce length error = %v, want nonce length error (must not panic)", err)
	}
	leaky := &ServerState{AdminPasswordHash: "plaintext-leak"}
	if err := openEncryptedPayload(leaky, key, enc); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("outer plaintext secrets error = %v, want rejection", err)
	}
}

func TestStateEncryptionBindsEnvelopeHeader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server-state.json")
	key := "hex:" + strings.Repeat("ab", 32)
	store := NewStateStore(path)
	if err := store.SetEncryptionKey(key); err != nil {
		t.Fatalf("SetEncryptionKey: %v", err)
	}
	if err := store.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := store.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	raw := readRawState(t, path)
	if raw.Encrypted == nil {
		t.Fatal("state must be encrypted")
	}
	// kdf=none 时 salt 不参与密钥派生；旧实现不把 salt 纳入 AAD，篡改后仍能
	// 解密。新实现必须因信封头认证失败而拒绝。
	raw.Encrypted.Salt = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 16))
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal tampered state: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write tampered state: %v", err)
	}
	loaded := NewStateStore(path)
	if err := loaded.SetEncryptionKey(key); err != nil {
		t.Fatalf("SetEncryptionKey reload: %v", err)
	}
	if err := loaded.Load(); !errors.Is(err, ErrStateDecryptionFailed) {
		t.Fatalf("tampered envelope header Load error = %v, want ErrStateDecryptionFailed", err)
	}
}

func TestStateGenerationAnchorRejectsRollbackAndPlaintextDowngrade(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server-state.json")
	key := "hex:" + strings.Repeat("cd", 32)
	store := NewStateStore(path)
	if err := store.SetEncryptionKey(key); err != nil {
		t.Fatalf("SetEncryptionKey: %v", err)
	}
	if err := store.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if raw := readRawState(t, path); raw.Encrypted == nil || raw.Encrypted.Generation == 0 {
		t.Fatalf("initial encrypted state must carry generation >= 1: %+v", raw.Encrypted)
	}
	oldBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read old state: %v", err)
	}
	oldAnchor, err := os.ReadFile(stateGenerationAnchorPath(path))
	if err != nil {
		t.Fatalf("read generation anchor: %v", err)
	}
	if err := store.Save(); err != nil {
		t.Fatalf("second Save: %v", err)
	}
	newRaw := readRawState(t, path)
	if newRaw.Encrypted == nil || newRaw.Encrypted.Generation <= 1 {
		t.Fatalf("second Save must bump generation: %+v", newRaw.Encrypted)
	}

	// 整块回滚到旧密文：GCM 仍能验证通过，但 generation 落后于锚点。
	if err := os.WriteFile(path, oldBytes, 0o600); err != nil {
		t.Fatalf("restore old state bytes: %v", err)
	}
	rollback := NewStateStore(path)
	if err := rollback.SetEncryptionKey(key); err != nil {
		t.Fatalf("SetEncryptionKey rollback: %v", err)
	}
	if err := rollback.Load(); !errors.Is(err, ErrStateRollbackDetected) {
		t.Fatalf("rolled-back state Load error = %v, want ErrStateRollbackDetected", err)
	}

	// 把加密状态替换成明文：锚点存在且 >0 时必须拒绝降级。
	if err := os.WriteFile(stateGenerationAnchorPath(path), oldAnchor, 0o600); err != nil {
		t.Fatalf("restore anchor: %v", err)
	}
	plaintext := `{"schema_version":1,"devices":[],"settings":{}}`
	if err := os.WriteFile(path, []byte(plaintext), 0o600); err != nil {
		t.Fatalf("write plaintext downgrade: %v", err)
	}
	downgraded := NewStateStore(path)
	if err := downgraded.SetEncryptionKey(key); err != nil {
		t.Fatalf("SetEncryptionKey downgraded: %v", err)
	}
	if err := downgraded.Load(); !errors.Is(err, ErrStateRollbackDetected) {
		t.Fatalf("plaintext downgrade Load error = %v, want ErrStateRollbackDetected", err)
	}
}

func TestSplitStateKeyRejectsBlank(t *testing.T) {
	if _, _, err := splitStateKey("   "); err == nil {
		t.Fatal("blank state key must be rejected instead of fail-open")
	}
}

func TestSetTOTPConfigAndAdminPasswordRollbackOnPersistFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server-state.json")
	store := NewStateStore(path)
	if err := store.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := store.SetAdminPassword("OldPassword123!"); err != nil {
		t.Fatalf("baseline SetAdminPassword: %v", err)
	}
	// 同名目录占住 .tmp 路径，让后续写盘在 OpenFile 阶段失败。
	tmpBlocker := path + ".tmp"
	if err := os.Mkdir(tmpBlocker, 0o700); err != nil {
		t.Fatalf("mkdir tmp blocker: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBlocker) })

	if err := store.SetTOTPConfig(TOTPConfig{Secret: "JBSWY3DPEHPK3PXP", RecoveryHashes: []string{"hash"}, LastStep: 5}); err == nil {
		t.Fatal("SetTOTPConfig must fail when the state file cannot be written")
	}
	if cfg := store.TOTPConfig(); cfg.Enabled() || cfg.LastStep != 0 || len(cfg.RecoveryHashes) != 0 {
		t.Fatalf("failed SetTOTPConfig must roll back memory, got %+v", cfg)
	}
	if err := store.SetAdminPassword("NewPassword123!"); err == nil {
		t.Fatal("SetAdminPassword must fail when the state file cannot be written")
	}
	if !store.VerifyAdminPassword("OldPassword123!") {
		t.Fatal("failed SetAdminPassword must keep the old password active")
	}
}

func TestNewServerRefusesInterruptedRestoreMarkerAndOrphanBackups(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	cfg := &Config{Server: ServerConfig{Host: "127.0.0.1"}, Tunnel: TunnelConfig{Enabled: true}}
	cfg.SetDataDir(dataDir)

	marker := RestoreMarkerPath(dataDir)
	if err := os.WriteFile(marker, []byte("interrupted"), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	if _, err := NewServer(cfg, embed.FS{}); err == nil || !strings.Contains(err.Error(), "interrupted restore") {
		t.Fatalf("NewServer with restore marker error = %v, want interrupted restore refusal", err)
	}
	_ = os.Remove(marker)

	if err := os.MkdirAll(dataDir+".bak-20260101-000000", 0o700); err != nil {
		t.Fatalf("mkdir backup: %v", err)
	}
	if err := os.RemoveAll(dataDir); err != nil {
		t.Fatalf("remove dataDir: %v", err)
	}
	if _, err := NewServer(cfg, embed.FS{}); err == nil || !strings.Contains(err.Error(), "previous restore backups") {
		t.Fatalf("NewServer with orphan backup error = %v, want refusal to init empty state", err)
	}
}

func TestDeviceAndTunnelListProjectionPagination(t *testing.T) {
	gin.SetMode(gin.TestMode)
	config, store := newTestConfig(t)
	for i := 0; i < 4; i++ {
		store.AddDevice(&DeviceState{
			ID:          fmt.Sprintf("d%d", i),
			Name:        fmt.Sprintf("dev-%d", i),
			Status:      deviceStatusAuthorized,
			EncKey:      "secret-key-should-not-leak?",
			IPWhitelist: []string{"10.0.0.1"},
		})
	}
	clients := NewClientManager()
	clients.SetStore(store)
	srv := &Server{config: config, stateStore: store, clients: clients}

	call := func(fn gin.HandlerFunc, path, query string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, path+"?"+query, nil)
		fn(c)
		return w
	}

	w := call(srv.handleAPIListDevices, "/api/devices", "limit=2&offset=1")
	if w.Code != http.StatusOK {
		t.Fatalf("devices status = %d body=%s", w.Code, w.Body.String())
	}
	var devicesResp struct {
		Total   int `json:"total"`
		Devices []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &devicesResp); err != nil {
		t.Fatalf("decode devices: %v", err)
	}
	if devicesResp.Total != 4 || len(devicesResp.Devices) != 2 || devicesResp.Devices[0].ID != "d1" || devicesResp.Devices[1].ID != "d2" {
		t.Fatalf("devices page = %+v", devicesResp)
	}
	if wBad := call(srv.handleAPIListDevices, "/api/devices", "limit=0"); wBad.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit status = %d, want 400", wBad.Code)
	}

	tm := newTunnelTestManager(t, store, clients, 23000, 23010)
	srv.tunnelManager = tm
	for i := 0; i < 4; i++ {
		if err := tm.CreateTunnel(fmt.Sprintf("t%d", i), "d0", nil, "tcp", "127.0.0.1", 22, 23000+i, "public"); err != nil {
			t.Fatalf("CreateTunnel %d: %v", i, err)
		}
	}
	wT := call(srv.handleAPIListTunnels, "/api/tunnels", "limit=2&offset=1")
	if wT.Code != http.StatusOK {
		t.Fatalf("tunnels status = %d body=%s", wT.Code, wT.Body.String())
	}
	var tunnelsResp struct {
		Total   int          `json:"total"`
		Tunnels []TunnelView `json:"tunnels"`
	}
	if err := json.Unmarshal(wT.Body.Bytes(), &tunnelsResp); err != nil {
		t.Fatalf("decode tunnels: %v", err)
	}
	if tunnelsResp.Total != 4 || len(tunnelsResp.Tunnels) != 2 {
		t.Fatalf("tunnels page total=%d len=%d", tunnelsResp.Total, len(tunnelsResp.Tunnels))
	}
	if wAll := call(srv.handleAPIListTunnels, "/api/tunnels", ""); wAll.Code != http.StatusOK {
		t.Fatalf("tunnels no-query status = %d", wAll.Code)
	} else {
		var all struct {
			Total int `json:"total"`
		}
		_ = json.Unmarshal(wAll.Body.Bytes(), &all)
		if all.Total != 4 {
			t.Fatalf("tunnels default total=%d, want 4", all.Total)
		}
	}
}

func TestTunnelRatesEndpointAndStrictScriptCSP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv, _, _, _, _ := newPendingTunnelServer(t, "tunnel-rates")
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/tunnels/rates", nil)
	srv.handleAPIListTunnelRates(c)
	if w.Code != http.StatusOK {
		t.Fatalf("rates status = %d body=%s", w.Code, w.Body.String())
	}
	var body struct {
		Total   int              `json:"total"`
		Tunnels []TunnelRateView `json:"tunnels"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode rates: %v", err)
	}
	if body.Total != 1 || len(body.Tunnels) != 1 || body.Tunnels[0].TunnelID != "tunnel-rates" {
		t.Fatalf("rates body = %+v", body)
	}

	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodGet, "/health", nil)
	SecurityHeadersMiddleware()(c2)
	csp := w2.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || strings.Contains(csp, "script-src-attr") {
		t.Fatalf("CSP must not allow inline script/event handlers: %q", csp)
	}
}

func TestPublicAssetsServeScriptsWithoutAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	config, _ := newTestConfigUninitialized(t)
	srv, err := NewServer(config, web.StaticFS)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop() })
	srv.engine = gin.New()
	srv.registerRoutes()

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/assets/login.js", nil)
	srv.engine.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("public asset /assets/login.js status=%d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("public asset Content-Type = %q", ct)
	}
	if !strings.Contains(w.Body.String(), "register") && !strings.Contains(w.Body.String(), "login") {
		t.Fatal("served JS body looks wrong")
	}

	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/assets/secret.txt", nil)
	srv.engine.ServeHTTP(w2, req2)
	if w2.Code != http.StatusNotFound {
		t.Fatalf("non-whitelisted asset status=%d, want 404", w2.Code)
	}
}

func TestStaticPagesContainNoInlineEventHandlers(t *testing.T) {
	// 扫描嵌入的 HTML/JS：CSP 已移除 script-src-attr/unsafe-inline，页面里不能
	// 再出现内联 on* 事件属性或内联 <script> 内容。
	reInlineHandler := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	reInlineScript := regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>[\s]*[^<\s][^<]*</script>`)
	entries, err := fs.ReadDir(web.StaticFS, "static")
	if err != nil {
		t.Fatalf("ReadDir static: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !(strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".js")) {
			continue
		}
		data, err := fs.ReadFile(web.StaticFS, "static/"+name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if m := reInlineHandler.FindString(string(data)); m != "" {
			t.Fatalf("%s still has inline handler attribute %q", name, m)
		}
		if strings.HasSuffix(name, ".html") && reInlineScript.Match(data) {
			t.Fatalf("%s still has inline <script> body", name)
		}
	}
}

func TestClientWriterPreservesOrderAndUnblocksOnClose(t *testing.T) {
	serverConn, peerConn := newTestWebsocketPair(t)
	client := &Client{Conn: serverConn}
	client.StartWriter()
	t.Cleanup(func() { closeClientConn(client) })

	for i := 0; i < 5; i++ {
		if err := client.WriteJSON(common.Message{Type: "ping"}); err != nil {
			t.Fatalf("WriteJSON %d: %v", i, err)
		}
	}
	for i := 0; i < 5; i++ {
		readAgentMessage(t, peerConn, "ping", 2*time.Second)
	}
	closeClientConn(client)
	if err := client.WriteJSON(common.Message{Type: "ping"}); err == nil {
		t.Fatal("write after writer stopped must fail")
	}
}

func TestServerTunnelV3RejectsReplayAndReflection(t *testing.T) {
	srv, handler, client := newAADHandlerFixture(t)
	key := bytes.Repeat([]byte{9}, 32)
	if err := srv.cryptoMgr.SetKey("dev-1", key); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	client.seqEnabled = true
	client.SetEncryptionContext(true, srv.cryptoMgr.ContextFor("dev-1"))
	ctx, err := common.NewCryptoContextFromKey(key)
	if err != nil {
		t.Fatalf("ctx: %v", err)
	}
	makeFrame := func(t *testing.T, seq uint64, dir byte, data []byte) *common.BinaryTunnelData {
		t.Helper()
		frame, payload, err := common.NewBinaryTunnelDataFrameV3("tunnel-1", "conn-1", len(data)+common.TunnelEncryptionOverhead, false, seq, dir)
		if err != nil {
			t.Fatalf("build v3: %v", err)
		}
		enc, err := ctx.EncryptToAAD(payload, data, frame)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		decoded, err := common.DecodeBinaryTunnelDataFrame(frame[:len(frame)+len(enc)])
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		return decoded
	}
	msg := func(p *common.BinaryTunnelData) *common.Message {
		return &common.Message{Type: "tunnel_data_bin", BinaryData: p}
	}
	data := []byte("payload")
	if err := handler.handleTunnelDataBinary(client, msg(makeFrame(t, 1, common.TunnelFrameDirectionAgentToServer, data))); err != nil {
		t.Fatalf("valid v3 seq 1 rejected: %v", err)
	}
	if err := handler.handleTunnelDataBinary(client, msg(makeFrame(t, 1, common.TunnelFrameDirectionAgentToServer, data))); !errors.Is(err, common.ErrTunnelFrameSequence) {
		t.Fatalf("replayed seq 1 error = %v, want ErrTunnelFrameSequence", err)
	}
	if err := handler.handleTunnelDataBinary(client, msg(makeFrame(t, 2, common.TunnelFrameDirectionServerToAgent, data))); !errors.Is(err, common.ErrTunnelFrameSequence) {
		t.Fatalf("reflected frame error = %v, want ErrTunnelFrameSequence", err)
	}
	if err := handler.handleTunnelDataBinary(client, msg(makeFrame(t, 2, common.TunnelFrameDirectionAgentToServer, data))); err != nil {
		t.Fatalf("valid v3 seq 2 rejected: %v", err)
	}
}
