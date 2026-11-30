package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// newExternalGateServer 构造一台只带公网侧门禁所需部件的服务端：
// 黑名单、隧道侧限流器、一个真的 TunnelManager（externalConnAllowed 用它
// 拿 server 指针）。
func newExternalGateServer(t *testing.T, blacklistThreshold int, portLimit int) (*Server, *BlacklistManager, *TunnelManager) {
	t.Helper()
	bm := NewBlacklistManager(blacklistThreshold, "")
	t.Cleanup(bm.Stop)
	limiter := NewRateLimiter(portLimit, time.Minute)
	t.Cleanup(limiter.Stop)

	srv := &Server{blacklist: bm, portLimiter: limiter}
	tm := NewTunnelManager(srv, 10000, 10100)
	t.Cleanup(tm.CloseAll)
	return srv, bm, tm
}

func gateTunnel(tunnelID string, publicPort int, clientID string) *Tunnel {
	return &Tunnel{TunnelID: tunnelID, ClientID: clientID, PublicPort: publicPort}
}

func (bm *BlacklistManager) testViolationCount(ip string) int {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	if state := bm.violation[clientIPKey(ip)]; state != nil {
		return state.count
	}
	return 0
}

func (bm *BlacklistManager) testScanTableSize() int {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	return len(bm.scan)
}

// ① 新装：默认 120，绝不是 0（0 等于把公网侧限流关掉）。
func TestExternalConnPerMinDefaultsTo120(t *testing.T) {
	t.Parallel()
	if got := defaultSettings().ExternalConnPerMin; got != defaultExternalConnPerMin {
		t.Fatalf("defaultSettings().ExternalConnPerMin = %d, want %d", got, defaultExternalConnPerMin)
	}
	if defaultExternalConnPerMin != 120 {
		t.Fatalf("defaultExternalConnPerMin = %d, want 120", defaultExternalConnPerMin)
	}

	// initNew 走 defaultSettings：全新数据目录第一次加载就该是 120。
	store := NewStateStore(filepath.Join(t.TempDir(), "server-state.json"))
	t.Cleanup(store.Stop)
	if err := store.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := store.GetSettings().ExternalConnPerMin; got != 120 {
		t.Fatalf("a fresh install reports external_conn_per_min = %d, want 120", got)
	}
}

// ② 旧 state：没有该字段 = 零值 = 120；显式写 0 也回落到 120（这一项不可关闭）。
func TestLegacyStateBackfillsExternalConnPerMin(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{name: "missing field", body: `{"settings":{"max_conn_per_min":10},"devices":[]}`},
		{name: "explicit zero", body: `{"settings":{"external_conn_per_min":0},"devices":[]}`},
		{name: "negative value", body: `{"settings":{"external_conn_per_min":-5},"devices":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server-state.json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write state: %v", err)
			}
			store := NewStateStore(path)
			t.Cleanup(store.Stop)
			if err := store.Load(); err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := store.GetSettings().ExternalConnPerMin; got != 120 {
				t.Fatalf("%s: external_conn_per_min = %d, want 120 (unclosable limit)", tc.name, got)
			}
		})
	}
}

func putSettings(t *testing.T, srv *Server, body string) (int, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.PUT("/api/settings", srv.handleAPIUpdateSettings)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	engine.ServeHTTP(recorder, request)
	return recorder.Code, recorder.Body.String()
}

// ③④ PUT 校验：0/-1/1000001 → 400 且状态不变；300 → 200；旧前端（不带该字段）
// 不改值。
func TestSettingsExternalConnPerMinValidation(t *testing.T) {
	t.Parallel()
	srv := newObserveTestServer(t)

	for _, body := range []string{
		`{"external_conn_per_min":0}`,
		`{"external_conn_per_min":-1}`,
		`{"external_conn_per_min":1000001}`,
	} {
		code, resp := putSettings(t, srv, body)
		if code != http.StatusBadRequest {
			t.Fatalf("PUT %s = %d, want 400: %s", body, code, resp)
		}
		if !strings.Contains(resp, "external_conn_per_min") {
			t.Fatalf("PUT %s error must name the field: %s", body, resp)
		}
		if got := srv.stateStore.GetSettings().ExternalConnPerMin; got != 120 {
			t.Fatalf("a rejected PUT must not change the value, got %d", got)
		}
	}

	if code, resp := putSettings(t, srv, `{"external_conn_per_min":300}`); code != http.StatusOK {
		t.Fatalf("PUT 300 = %d, want 200: %s", code, resp)
	}
	if got := srv.stateStore.GetSettings().ExternalConnPerMin; got != 300 {
		t.Fatalf("after PUT 300 the setting = %d", got)
	}

	// 旧前端：请求体里没有这个字段，pointer patch 必须保持原值。
	if code, resp := putSettings(t, srv, `{"max_conn_per_min":10}`); code != http.StatusOK {
		t.Fatalf("legacy PUT = %d, want 200: %s", code, resp)
	}
	if got := srv.stateStore.GetSettings().ExternalConnPerMin; got != 300 {
		t.Fatalf("a legacy PUT without the field changed the value to %d", got)
	}
	if got := srv.stateStore.GetSettings().MaxConnPerMin; got != 10 {
		t.Fatalf("max_conn_per_min = %d, want 10", got)
	}
}

// ③ 热更新不用重启：PUT 之后新额度立刻作用在 portLimiter 上。
func TestExternalConnPerMinHotUpdate(t *testing.T) {
	t.Parallel()
	srv := newObserveTestServer(t)

	if code, resp := putSettings(t, srv, `{"external_conn_per_min":2}`); code != http.StatusOK {
		t.Fatalf("PUT 2 = %d: %s", code, resp)
	}

	key := "203.0.113.44|10000"
	if !srv.portLimiter.Allow(key) {
		t.Fatal("first connection denied right after the update")
	}
	if !srv.portLimiter.Allow(key) {
		t.Fatal("second connection denied; the new limit should be 2")
	}
	if srv.portLimiter.Allow(key) {
		t.Fatal("third connection allowed: the new limit did not take effect without a restart")
	}
}

// 门禁顺序：手动封禁（含白名单地址）必须拒。
func TestExternalConnManualBanBeatsWhitelist(t *testing.T) {
	t.Parallel()
	srv, bm, tm := newExternalGateServer(t, 100, 100)
	const ip = "59.68.1.135"
	srv.globalWhitelist.Store(newIPMatcher([]string{ip}))
	if err := bm.AddManual(ip, "admin", 0); err != nil {
		t.Fatalf("AddManual: %v", err)
	}

	if tm.externalConnAllowed(gateTunnel("t-1", 10004, "dev-1"), ip) {
		t.Fatal("a manual ban must reject even a globally whitelisted address")
	}
}

// 门禁顺序：全局白名单放行自动封禁（误封 stopgap 就靠这条），但不放行手动封禁
// （由上一条用例钉住）。
func TestExternalConnWhitelistBypassesAutoBan(t *testing.T) {
	t.Parallel()
	srv, bm, tm := newExternalGateServer(t, 1, 100)
	const ip = "59.68.1.135"
	srv.globalWhitelist.Store(newIPMatcher([]string{ip}))

	if !bm.AddViolation(ip, "login") {
		t.Fatal("threshold 1: one violation must auto-blacklist")
	}
	if !bm.IsAutoBlacklisted(ip) {
		t.Fatal("the auto ban was not recorded")
	}
	if !tm.externalConnAllowed(gateTunnel("t-1", 10004, "dev-1"), ip) {
		t.Fatal("a global whitelist must bypass an automatic ban")
	}
}

// 门禁顺序：没有白名单时自动封禁必须拒。
func TestExternalConnAutoBanRejects(t *testing.T) {
	t.Parallel()
	_, bm, tm := newExternalGateServer(t, 1, 100)
	const ip = "203.0.113.50"
	if !bm.AddViolation(ip, "login") {
		t.Fatal("threshold 1: one violation must auto-blacklist")
	}
	if tm.externalConnAllowed(gateTunnel("t-1", 10004, "dev-1"), ip) {
		t.Fatal("an auto-banned address must be rejected")
	}
}

// ⑦ 限流键是 (IP, 端口)：单端口刷 100 次只被限流，既不产生违规也不封禁；
// 换端口有自己的预算。
func TestExternalConnLimitIsPerIPAndPort(t *testing.T) {
	t.Parallel()
	_, bm, tm := newExternalGateServer(t, 100, 2)
	const ip = "203.0.113.51"
	tunnelA := gateTunnel("t-a", 10001, "dev-1")
	tunnelB := gateTunnel("t-b", 10002, "dev-1")

	for i := 0; i < 2; i++ {
		if !tm.externalConnAllowed(tunnelA, ip) {
			t.Fatalf("connection #%d to a fresh (ip,port) budget must be allowed", i+1)
		}
	}
	if tm.externalConnAllowed(tunnelA, ip) {
		t.Fatal("the third connection to the same (ip,port) must be rate limited")
	}

	// 同一个 IP 换端口不受前面的额度影响（键里带端口）。
	if !tm.externalConnAllowed(tunnelB, ip) {
		t.Fatal("another public port must have its own budget")
	}

	// 单端口继续刷：只被限流，不进黑名单、不计违规。
	for i := 0; i < 100; i++ {
		tm.externalConnAllowed(tunnelA, ip)
	}
	if entries := bm.List(); len(entries) != 0 {
		t.Fatalf("rate limiting must not blacklist anyone, got %d entries", len(entries))
	}
	if got := bm.testViolationCount(ip); got != 0 {
		t.Fatalf("rate limiting recorded %d violations; only login/scan may", got)
	}
}

// ⑥ 门禁层的多端口扫描：第 6 个端口触发一次 scan 违规，但**不拒绝当前连接**；
// 累计到阈值才自动封禁，reason 里能看出是扫描。
func TestExternalConnScanRecordsViolationWithoutRejecting(t *testing.T) {
	t.Parallel()
	_, bm, tm := newExternalGateServer(t, 10, 1000)
	const ip = "203.0.113.52"

	round := func() {
		for i := 0; i < scanPortThreshold; i++ {
			port := 10001 + i
			if !tm.externalConnAllowed(gateTunnel(fmt.Sprintf("t-%d", port), port, "dev-1"), ip) {
				t.Fatalf("port %d: the connection completing a scan must still be served", port)
			}
		}
	}

	round()
	if got := bm.testViolationCount(ip); got != 1 {
		t.Fatalf("after one 6-port scan violations = %d, want 1", got)
	}

	// 重复扫描可以再触发（触发时清空端口集合）。
	for i := 0; i < 9; i++ {
		round()
	}
	if !bm.IsAutoBlacklisted(ip) {
		t.Fatal("10 scans against a threshold of 10 must auto-blacklist")
	}
	entries := bm.List()
	if len(entries) != 1 {
		t.Fatalf("blacklist entries = %d, want 1", len(entries))
	}
	if !strings.Contains(entries[0].Reason, "auto: scan") {
		t.Fatalf("reason = %q, want it to name the scan source", entries[0].Reason)
	}

	// 封禁之后的连接才被拒。
	if tm.externalConnAllowed(gateTunnel("t-10001", 10001, "dev-1"), ip) {
		t.Fatal("an auto-banned scanner must be rejected on the next connection")
	}
}

// ⑧ 公网端口少于阈值时永远不触发：5 个端口反复刷 10 轮也不算扫描。
func TestExternalConnFewPortsNeverTriggerScan(t *testing.T) {
	t.Parallel()
	_, bm, tm := newExternalGateServer(t, 1, 1000)
	const ip = "203.0.113.53"

	for round := 0; round < 10; round++ {
		for i := 0; i < scanPortThreshold-1; i++ { // 只有 5 个不同端口
			port := 10001 + i
			if !tm.externalConnAllowed(gateTunnel(fmt.Sprintf("t-%d", port), port, "dev-1"), ip) {
				t.Fatalf("port %d: legitimate multi-service traffic must not be rejected", port)
			}
		}
	}
	if got := bm.testViolationCount(ip); got != 0 {
		t.Fatalf("5 distinct ports produced %d violations; the threshold is %d", got, scanPortThreshold)
	}
	if len(bm.List()) != 0 {
		t.Fatal("no auto entry must be created from a sub-threshold port spread")
	}
}

// 设备白名单在扫描观察之前放行：白名单测试流量不该被记成扫描。
func TestExternalConnDeviceWhitelistSkipsScan(t *testing.T) {
	t.Parallel()
	srv, bm, tm := newExternalGateServer(t, 1, 1000)
	_, store := newTestConfig(t)
	store.AddDevice(&DeviceState{
		ID:          "dev-1",
		Status:      deviceStatusAuthorized,
		IPWhitelist: []string{"203.0.113.60"},
	})
	srv.deviceMgr = NewDeviceManager(store, nil)
	const ip = "203.0.113.60"

	for i := 0; i < scanPortThreshold; i++ {
		port := 10001 + i
		if !tm.externalConnAllowed(gateTunnel(fmt.Sprintf("t-%d", port), port, "dev-1"), ip) {
			t.Fatalf("port %d: device-whitelisted traffic must be allowed", port)
		}
	}
	if got := bm.testViolationCount(ip); got != 0 {
		t.Fatalf("device-whitelisted traffic recorded %d scan violations", got)
	}
	// 违规计数在自动封禁那一刻会被清零，所以只看计数会漏掉「已经被封」这种情况；
	// 黑名单条目必须同时为空。
	if entries := bm.List(); len(entries) != 0 {
		t.Fatalf("device-whitelisted traffic produced %d blacklist entries", len(entries))
	}
}

// 日志与黑名单文案：scan 来源必须能在 blacklist.json 里读出来。
func TestScanViolationReasonIsReadable(t *testing.T) {
	t.Parallel()
	bm := NewBlacklistManager(1, "")
	t.Cleanup(bm.Stop)
	const ip = "203.0.113.61"
	if !bm.AddViolation(ip, "scan") {
		t.Fatal("threshold 1: a scan violation must auto-blacklist")
	}
	entries := bm.List()
	if len(entries) != 1 || entries[0].Reason != "auto: scan violations reached threshold" {
		t.Fatalf("entries = %+v, want a single entry with the scan reason", entries)
	}
	if entries[0].Source != blacklistSourceAuto {
		t.Fatalf("source = %q, want %q", entries[0].Source, blacklistSourceAuto)
	}
}

// 黑名单文件里也能读出来（面板/运维靠它区分来源）。
func TestScanViolationPersistsSourceInFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "blacklist.json")
	bm := NewBlacklistManager(1, path)
	t.Cleanup(bm.Stop)
	if !bm.AddViolation("203.0.113.62", "scan") {
		t.Fatal("threshold 1: a scan violation must auto-blacklist")
	}
	if err := bm.flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read blacklist: %v", err)
	}
	var file blacklistFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("decode blacklist: %v", err)
	}
	if len(file.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(file.Entries))
	}
	if !strings.Contains(file.Entries[0].Reason, "scan") {
		t.Fatalf("persisted reason = %q, want it to mention scan", file.Entries[0].Reason)
	}
}
