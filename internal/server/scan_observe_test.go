package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// ⑥ 6 个不同公网端口 / 10 分钟 = 一次扫描；触发后清空端口集合，所以可以再次
// 触发；5 个端口永远不够。
func TestObservePublicPortThreshold(t *testing.T) {
	t.Parallel()
	bm := NewBlacklistManager(100, "")
	t.Cleanup(bm.Stop)
	const ip = "203.0.113.90"

	for port := 10000; port < 10000+scanPortThreshold-1; port++ {
		if bm.ObservePublicPort(ip, port) {
			t.Fatalf("port %d: triggered with only %d distinct ports", port, port-10000+1)
		}
	}
	if !bm.ObservePublicPort(ip, 10000+scanPortThreshold-1) {
		t.Fatalf("%d distinct ports must trigger a scan", scanPortThreshold)
	}
	// 触发即清空：同一批端口再来一次必须重新攒够 threshold 才触发。
	if bm.ObservePublicPort(ip, 10000) {
		t.Fatal("the port set was not cleared after a trigger: a single new port re-fired")
	}
	for port := 10001; port < 10000+scanPortThreshold-1; port++ {
		bm.ObservePublicPort(ip, port)
	}
	if !bm.ObservePublicPort(ip, 10005) {
		t.Fatal("a second scan round must be able to trigger again")
	}
}

// ⑦ 单端口刷 100 次不算扫描。
func TestObservePublicPortSinglePortNeverTriggers(t *testing.T) {
	t.Parallel()
	bm := NewBlacklistManager(100, "")
	t.Cleanup(bm.Stop)
	const ip = "203.0.113.91"
	for i := 0; i < 100; i++ {
		if bm.ObservePublicPort(ip, 10004) {
			t.Fatalf("iteration %d: repeated traffic to one port fired a scan", i)
		}
	}
}

// ⑥ 观察时按端口时间戳 prune：10 分钟以前的端口必须失效，不能把窗口拉长。
func TestObservePublicPortPrunesStalePorts(t *testing.T) {
	t.Parallel()
	bm := NewBlacklistManager(100, "")
	t.Cleanup(bm.Stop)
	const ip = "203.0.113.92"
	key := clientIPKey(ip)

	// 先访问 5 个端口，然后把其中一个的时间戳改成 11 分钟前。
	for port := 10000; port < 10000+scanPortThreshold-1; port++ {
		bm.ObservePublicPort(ip, port)
	}
	bm.mu.Lock()
	bm.scan[key].ports[10000] = time.Now().Add(-scanPortWindow - time.Minute)
	bm.mu.Unlock()

	// 再摸一个新端口：过期那个必须已被 prune，所以只有 5 个有效端口。
	if bm.ObservePublicPort(ip, 10020) {
		t.Fatal("a stale port was still counted, so the window is longer than 10 minutes")
	}
	// 重新访问那个曾经的端口，此时应该凑满第 6 个不同端口。
	if !bm.ObservePublicPort(ip, 10000) {
		t.Fatal("re-accessing the pruned port must count as a new distinct port")
	}
}

// ⑨ 观察表必须有界：4097 个来源不 panic、size 不超过 4096。
func TestObservePublicPortTableIsBounded(t *testing.T) {
	t.Parallel()
	bm := NewBlacklistManager(100, "")
	t.Cleanup(bm.Stop)

	for i := 0; i <= scanMaxIPs; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/256, i%256)
		bm.ObservePublicPort(ip, 10000)
	}
	if got := bm.testScanTableSize(); got > scanMaxIPs {
		t.Fatalf("scan table size = %d, want <= %d", got, scanMaxIPs)
	}
	if got := bm.testScanTableSize(); got == 0 {
		t.Fatal("the scan table is empty; the bound test proved nothing")
	}
}

// ⑩ 同一个扫描事件并发到达时只有一个调用方拿到 true，且不发生自锁。
func TestObservePublicPortConcurrentSingleTrigger(t *testing.T) {
	t.Parallel()
	bm := NewBlacklistManager(100, "")
	t.Cleanup(func() {
		if t.Failed() {
			// 自锁时 Stop 里也要取 bm.mu，会被一起卡住：跳过收尾，让失败本身
			// 报出来，而不是把整包变成超时。
			return
		}
		bm.Stop()
	})
	const ip = "203.0.113.93"

	start := make(chan struct{})
	var triggers atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < scanPortThreshold; i++ {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			<-start
			if bm.ObservePublicPort(ip, port) {
				triggers.Add(1)
			}
		}(10000 + i)
	}
	close(start)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		// 锁内调用 AddViolation 会在这里现形：5 秒内没有全部返回就是自锁。
		t.Fatal("ObservePublicPort deadlocked: it must not call AddViolation (or take bm.mu twice) while holding bm.mu")
	}

	if got := triggers.Load(); got != 1 {
		t.Fatalf("one scan event produced %d triggers, want exactly 1", got)
	}
}

// ⑪ 黑名单表全是手动条目（已满）时，扫描触发也不能崩、不能挤掉手动封禁。
func TestScanOnFullManualBlacklist(t *testing.T) {
	t.Parallel()
	bm := NewBlacklistManager(1, "")
	t.Cleanup(bm.Stop)

	bm.mu.Lock()
	for i := 0; i < blacklistMaxEntries; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", i/65536%256, i/256%256, i%256)
		bm.entries[ip] = &BlacklistEntry{IP: ip, Reason: "manual", Source: blacklistSourceManual, AddedAt: time.Now()}
	}
	bm.mu.Unlock()

	const scanner = "203.0.113.94"
	for port := 10000; port < 10000+scanPortThreshold; port++ {
		if bm.ObservePublicPort(scanner, port) {
			// 表满时 AddViolation 会放弃这次自动拉黑（绝不淘汰手动条目）。
			if bm.AddViolation(scanner, "scan") {
				t.Fatal("AddViolation reported success while the table is full of manual entries")
			}
		}
	}
	if bm.IsAutoBlacklisted(scanner) {
		t.Fatal("a scanner was auto-blacklisted by evicting manual entries")
	}
	if got := len(bm.List()); got != blacklistMaxEntries {
		t.Fatalf("entries = %d, want %d: a manual ban was dropped", got, blacklistMaxEntries)
	}
}

// ⑤ WS 重连风暴（同一 NAT 后面一次发版抖动）只被限流，绝不产生自动封禁。
func TestWSRateLimitDoesNotAutoBlacklist(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	srv, bm, _ := newExternalGateServer(t, 1, 100) // 阈值 1：任何违规都会立刻封
	rl := NewRateLimiter(1, time.Minute)
	t.Cleanup(rl.Stop)

	engine := gin.New()
	engine.GET("/ws", ConnRateLimitMiddleware(rl, srv), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	const addr = "198.51.100.20:5555"
	statuses := make(map[int]int)
	for i := 0; i < 6; i++ {
		statuses[doRequest(engine, http.MethodGet, "/ws", addr)]++
	}
	if statuses[http.StatusOK] != 1 || statuses[http.StatusTooManyRequests] != 5 {
		t.Fatalf("WS storm statuses = %v, want 1×200 + 5×429", statuses)
	}
	if entries := bm.List(); len(entries) != 0 {
		t.Fatalf("WS rate limiting created %d blacklist entries: agent reconnects sit behind one NAT", len(entries))
	}
	if got := bm.testViolationCount("198.51.100.20"); got != 0 {
		t.Fatalf("WS rate limiting recorded %d violations, want 0", got)
	}
}

// ⑬ 登录爆破仍然计违规并自动封禁，reason 里能看出是 login。
func TestLoginRateLimitStillAutoBlacklists(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	srv, bm, _ := newExternalGateServer(t, 1, 100)
	rl := NewRateLimiter(1, time.Minute)
	t.Cleanup(rl.Stop)

	engine := gin.New()
	engine.POST("/api/login", LoginRateLimitMiddleware(rl, srv), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	const addr = "198.51.100.30:5555"
	if code := doRequest(engine, http.MethodPost, "/api/login", addr); code != http.StatusOK {
		t.Fatalf("first login = %d, want 200", code)
	}
	if code := doRequest(engine, http.MethodPost, "/api/login", addr); code != http.StatusTooManyRequests {
		t.Fatalf("second login = %d, want 429", code)
	}

	if !bm.IsAutoBlacklisted("198.51.100.30") {
		t.Fatal("a login brute-force violation must still auto-blacklist")
	}
	entries := bm.List()
	if len(entries) != 1 || entries[0].Reason != "auto: login violations reached threshold" {
		t.Fatalf("entries = %+v, want one entry naming the login source", entries)
	}
}

// 门禁：自动封禁对 WS 生效（与登录同一顺序），但白名单仍然放行。
func TestWSMiddlewareAutoBanOrder(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	srv, bm, _ := newExternalGateServer(t, 1, 100)
	rl := NewRateLimiter(100, time.Minute)
	t.Cleanup(rl.Stop)

	engine := gin.New()
	engine.GET("/ws", ConnRateLimitMiddleware(rl, srv), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	const banned = "198.51.100.40"
	const allowed = "198.51.100.41"
	bm.AddViolation(banned, "login")
	bm.AddViolation(allowed, "login")
	srv.globalWhitelist.Store(newIPMatcher([]string{allowed}))

	if code := doRequest(engine, http.MethodGet, "/ws", banned+":5555"); code != http.StatusForbidden {
		t.Fatalf("auto-banned WS = %d, want 403", code)
	}
	if code := doRequest(engine, http.MethodGet, "/ws", allowed+":5555"); code != http.StatusOK {
		t.Fatalf("whitelisted WS = %d, want 200 (the whitelist bypasses auto bans)", code)
	}

	// 手动封禁连白名单都不豁免。
	bm.AddManual(allowed, "admin", 0)
	if code := doRequest(engine, http.MethodGet, "/ws", allowed+":5555"); code != http.StatusForbidden {
		t.Fatalf("manually banned + whitelisted WS = %d, want 403", code)
	}
}

// 黑名单拆分本身：/64 聚合键只算自动，精确地址只算手动。
func TestBlacklistSourceSeparation(t *testing.T) {
	t.Parallel()
	bm := NewBlacklistManager(100, "")
	t.Cleanup(bm.Stop)

	if err := bm.AddManual("203.0.113.100", "admin", 0); err != nil {
		t.Fatalf("AddManual: %v", err)
	}
	if !bm.IsManuallyBlacklisted("203.0.113.100") || bm.IsAutoBlacklisted("203.0.113.100") {
		t.Fatal("an exact-IP manual entry must be manual only")
	}

	// IPv6 自动封禁记在 /64 上：前缀里任意地址都算 auto，meta 上不算 manual。
	bm.SetThreshold(1)
	if !bm.AddViolation("2001:db8:1:2::5", "login") {
		t.Fatal("threshold 1: the /64 aggregate must be auto-blacklisted")
	}
	if !bm.IsAutoBlacklisted("2001:db8:1:2::99") {
		t.Fatal("another address in the same /64 must be covered by the auto ban")
	}
	if bm.IsManuallyBlacklisted("2001:db8:1:2::99") {
		t.Fatal("an auto /64 aggregate must not be reported as manual")
	}
	var autoReason string
	for _, entry := range bm.List() {
		if strings.Contains(entry.IP, "/") {
			autoReason = entry.Reason
		}
	}
	if !strings.Contains(autoReason, "auto: login") {
		t.Fatalf("auto reason = %q, want it to name the login source", autoReason)
	}
}
