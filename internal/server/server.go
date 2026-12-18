package server

import (
	"context"
	"crypto/ed25519"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"

	"goremote/internal/buildinfo"
	"goremote/internal/common"
)

const (
	httpReadHeaderTimeout = 5 * time.Second
	httpReadTimeout       = 15 * time.Second
	httpWriteTimeout      = 30 * time.Second
	httpIdleTimeout       = 2 * time.Minute
	httpMaxHeaderBytes    = 32 * 1024

	minConnectionReadTimeout = 60 * time.Second

	// 管理写接口（改密、TOTP setup/disable/recover）独立限流：10 次 / 5 分钟。
	// 一次正常启用流程约 3-4 次，5 次会把「启用 + 关闭」这种合法序列顶到 429。
	adminWriteLimit  = 10
	adminWriteWindow = 5 * time.Minute
)

type Server struct {
	Addr       string
	tlsEnabled bool
	tlsCert    string
	tlsKey     string

	config   *Config
	staticFS embed.FS

	clients       *ClientManager
	handler       *Handler
	tunnelManager *TunnelManager
	adminAuth     *AdminAuth
	setupMgr      *SetupManager
	cryptoMgr     *common.CryptoManager
	stateStore    *StateStore
	deviceMgr     *DeviceManager
	loginLimiter  *RateLimiter
	setupLimiter  *RateLimiter
	// adminWriteLimiter 是管理写接口（改密、TOTP 开关）的独立限流：
	// 这些接口位于 session 之后，不能只靠登录限流兜底。
	adminWriteLimiter *RateLimiter
	connLimiter       *RateLimiter
	portLimiter       *RateLimiter
	blacklist         *BlacklistManager

	globalWhitelist  atomic.Pointer[ipMatcher]
	heartbeatTimeout atomic.Int64
	heartbeatPeriod  atomic.Int64

	upgrader    websocket.Upgrader
	engine      *gin.Engine
	httpSrv     *http.Server
	stopCh      chan struct{}
	stopOnce    sync.Once
	stopErr     error
	wg          sync.WaitGroup
	connWG      sync.WaitGroup
	httpWG      sync.WaitGroup
	connsMu     sync.Mutex
	conns       map[*Client]struct{}
	settingsMu  sync.Mutex
	lifecycleMu sync.Mutex
	stopped     bool
	stoppedFlag atomic.Bool

	// dataLock 是 data/.lock 上的排它锁：NewServer 在 Load 之前就必须拿到，
	// 否则第二个实例会在持锁失败前先 Load/迁移并重写磁盘状态。持有到 Stop
	// 最后才释放，备份恢复命令靠它判断「现在不能动这份数据」。
	dataLock *common.FileLock

	maxBodyBytes atomic.Int64
}

// ExitStateError 是「数据目录不可用」的进程退出码：缺 state key、key 不对、
// 状态文件比二进制新、文件损坏。运维单元必须配 RestartPreventExitStatus=2，
// 否则 Restart=always 会把这个重试也不会好的失败每几秒重拉一次，把日志刷满、
// 也让真正的原因更难被看见。
const ExitStateError = 2

// NewServer 构造服务对象。状态读不出来时返回错误而不是 panic：这是部署
// 错误（缺 key、错 key、版本太新、文件损坏），运维需要一句话和一个退出码，
// 而不是一屏 goroutine 栈。
//
// 绝不降级成「空状态启动」：那会在下一次落盘时把真实的管理员密码、设备与
// 隧道定义覆盖成空，把一次可修复的部署错误变成一次数据丢失。
func NewServer(config *Config, staticFS embed.FS) (*Server, error) {
	if config.Security.StateKeyFromFlag {
		slog.Warn("--state-key is visible in the process command line (ps, systemctl show ExecStart); use GOREMOTE_STATE_KEY or --state-key-file instead")
	}
	dataDir := config.DataDir()
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory %s: %w", dataDir, err)
	}
	// 锁必须在 Load 之前获取：Load 可能做 schema/明文→密文迁移并重写磁盘。
	// 如果等 Start 才拿锁，第二个实例会先完成读改写再因锁失败退出，把正在
	// 运行的实例的状态覆盖掉。
	dataLock, lockErr := common.TryLockFile(filepath.Join(dataDir, ".lock"))
	if lockErr != nil {
		if errors.Is(lockErr, common.ErrLockBusy) {
			return nil, fmt.Errorf("another goremote-server is already using the data dir %s (data/.lock is held); stop it before starting a second instance or restoring a backup", dataDir)
		}
		return nil, lockErr
	}
	lockOwned := true
	defer func() {
		if lockOwned {
			_ = dataLock.Release()
		}
	}()

	statePath := filepath.Join(dataDir, "server-state.json")
	if err := checkRestoreInterrupted(dataDir, statePath); err != nil {
		return nil, err
	}
	stateStore := NewStateStore(statePath)
	stateStore.SetStateKDFLegacy(config.Security.StateKDFLegacy)
	if err := stateStore.SetEncryptionKey(config.Security.StateKey); err != nil {
		return nil, fmt.Errorf("invalid state encryption key: %w", err)
	}
	if err := stateStore.Load(); err != nil {
		return nil, describeStateLoadFailure(dataDir, statePath, err)
	}
	if len(stateStore.GetServerSignPrivkey()) != ed25519.PrivateKeySize || len(stateStore.GetServerSignPubkey()) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("the state file %s has no usable server signing keys (the record is corrupt or was written by a broken build)\n  fix: restore a backup, or remove the file only if this is a fresh install: goremote-server restore --from <archive> --data %s", statePath, dataDir)
	}

	adminAuth := NewAdminAuth(stateStore)
	setupMgr := NewSetupManager(stateStore)
	cryptoMgr := common.NewCryptoManager()
	deviceMgr := NewDeviceManager(stateStore, cryptoMgr)

	settings := stateStore.GetSettings()
	s := &Server{
		Addr:              config.Addr(),
		tlsEnabled:        config.Server.TLS.Enabled,
		tlsCert:           config.Server.TLS.Cert,
		tlsKey:            config.Server.TLS.Key,
		config:            config,
		staticFS:          staticFS,
		clients:           NewClientManager(),
		stateStore:        stateStore,
		adminAuth:         adminAuth,
		setupMgr:          setupMgr,
		cryptoMgr:         cryptoMgr,
		deviceMgr:         deviceMgr,
		blacklist:         NewBlacklistManager(settings.BlacklistThreshold, filepath.Join(filepath.Dir(statePath), "blacklist.json")),
		loginLimiter:      NewRateLimiter(settings.LoginRateLimit, time.Minute),
		setupLimiter:      NewRateLimiter(setupRateLimit, setupRateWindow),
		adminWriteLimiter: NewRateLimiter(adminWriteLimit, adminWriteWindow),
		connLimiter:       NewRateLimiter(settings.MaxConnPerMin, time.Minute),
		portLimiter:       NewRateLimiter(clampExternalConnPerMin(settings.ExternalConnPerMin), time.Minute),
		stopCh:            make(chan struct{}),
		dataLock:          dataLock,
		conns:             make(map[*Client]struct{}),
	}
	lockOwned = false

	s.clients.SetStore(stateStore)
	s.handler = NewHandler(s)

	if config.Tunnel.Enabled {
		s.tunnelManager = NewTunnelManager(s, settings.PortRangeStart, settings.PortRangeEnd)
		// 定义先进内存占端口，不 bind：等设备 register_ok 之后重放。
		s.tunnelManager.LoadDefinitions(stateStore.GetTunnels())
	}
	s.globalWhitelist.Store(newIPMatcher(settings.GlobalWhitelist))
	s.applyRuntimeSettings(settings)

	s.upgrader = websocket.Upgrader{
		CheckOrigin:     s.buildOriginChecker(config.Security.AllowedOrigins),
		ReadBufferSize:  32 * 1024,
		WriteBufferSize: 32 * 1024,
	}

	return s, nil
}

// describeStateLoadFailure 把底层加载错误翻译成「哪里坏了 + 下一步做什么」。
//
// 三类失败各自的修法完全不同，混成一句 "failed to load server state" 等于
// 让运维去读 Go 栈：缺 key 要去拿 key，key 错要换 key，版本太新要升级二进制。
// RestoreMarkerPath 返回崩溃恢复挂起标记的路径。restore 交换数据目录前写入，
// 第二次 rename 成功后清除；服务端启动发现它（或数据目录缺失但有 .bak-*）
// 时拒绝把缺失目录当作全新安装初始化，避免在恢复中断后写出一份空状态。
func RestoreMarkerPath(dataDir string) string {
	clean := filepath.Clean(dataDir)
	return filepath.Join(filepath.Dir(clean), "."+filepath.Base(clean)+".restore-pending")
}

// checkRestoreInterrupted 检查上次恢复是否在交换目录中途崩溃。
func checkRestoreInterrupted(dataDir, statePath string) error {
	marker := RestoreMarkerPath(dataDir)
	if _, err := os.Stat(marker); err == nil {
		return fmt.Errorf("an interrupted restore marker exists at %s; inspect %s and any %s.bak-* directories, restore or remove the marker before starting the server", marker, dataDir, dataDir)
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := os.Stat(statePath); os.IsNotExist(err) {
		backups, globErr := filepath.Glob(dataDir + ".bak-*")
		if globErr == nil && len(backups) > 0 {
			return fmt.Errorf("data directory %s has no server-state.json but previous restore backups exist (%s); refusing to initialize an empty state. Inspect and restore the backup directory or remove them intentionally", dataDir, strings.Join(backups, ", "))
		}
	}
	return nil
}

func describeStateLoadFailure(dataDir, statePath string, err error) error {
	restoreHint := fmt.Sprintf("restore a backup: goremote-server restore --from <archive> --data %s", dataDir)
	switch {
	case errors.Is(err, ErrStateEncryptionKeyRequired):
		return fmt.Errorf("the state file %s is encrypted but no state key was provided\n  fix: set GOREMOTE_STATE_KEY, or point --state-key-file at the 0600 file holding the key\n  if the key is lost, %s", statePath, restoreHint)
	case errors.Is(err, ErrStateDecryptionFailed):
		return fmt.Errorf("the state key does not open %s (wrong key, or the encrypted blob was modified)\n  fix: start with the key this data directory was written with\n  if that key is lost, %s", statePath, restoreHint)
	case errors.Is(err, ErrStateTooNew):
		return fmt.Errorf("%w\n  fix: upgrade the goremote-server binary; do not start an older build, it would silently drop the fields it does not know", err)
	default:
		return fmt.Errorf("the state file %s could not be loaded: %w\n  fix: repair the file, or %s", statePath, err, restoreHint)
	}
}

// registerRoutes 注册全部 HTTP 路由。独立成方法是为了让路由表能在不真正
// 起监听的情况下被测试直接验证（NewServer 只建对象，Start 才监听）。
func (s *Server) registerRoutes() {
	// httpWG 跟踪所有非 hijack HTTP 请求；Shutdown 前后据此等待 in-flight
	// 管理请求退出，避免最终落盘之后还有 handler 改状态。
	s.engine.Use(func(c *gin.Context) {
		s.httpWG.Add(1)
		defer s.httpWG.Done()
		if s.stoppedFlag.Load() {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "server is shutting down"})
			return
		}
		c.Next()
	})
	// 用 slog 记录 panic 与堆栈（跟随日志轮转/采集），不走 gin.Recovery 直接写
	// stderr 并转储可能含 Cookie/Authorization 的请求头。
	s.engine.Use(gin.CustomRecovery(func(c *gin.Context, recovered interface{}) {
		slog.Error("http handler panic recovered",
			"error", fmt.Sprint(recovered),
			"method", c.Request.Method,
			"path", c.Request.URL.Path,
			"stack", string(debug.Stack()))
		c.AbortWithStatus(http.StatusInternalServerError)
	}))
	s.engine.Use(SecurityHeadersMiddleware())
	s.engine.Use(DynamicBodySizeLimitMiddleware(func() int64 {
		return s.maxBodyBytes.Load()
	}))
	s.engine.Use(SetupGateMiddleware(s.setupMgr))
	s.engine.Use(BrowserOriginGuardMiddlewareWithOrigin(s.publicOrigin()))

	s.engine.GET("/ws", ConnRateLimitMiddleware(s.connLimiter, s), s.handleConn)
	s.engine.GET("/health", s.handleHealth)
	s.engine.GET("/api/setup/status", s.handleSetupStatus)
	s.engine.POST("/api/setup/password", SetupRateLimitMiddleware(s.setupLimiter), s.handleSetupPassword)
	s.engine.POST("/api/setup/totp/start", AdminWriteRateLimitMiddleware(s.adminWriteLimiter), s.handleSetupTOTPStart)
	s.engine.POST("/api/setup/totp/enable", AdminWriteRateLimitMiddleware(s.adminWriteLimiter), s.handleSetupTOTPEnable)
	s.engine.POST("/api/setup/totp/skip", AdminWriteRateLimitMiddleware(s.adminWriteLimiter), s.handleSetupTOTPSkip)
	s.engine.POST("/api/login", LoginRateLimitMiddleware(s.loginLimiter, s), s.handleLogin)
	s.engine.POST("/api/login/totp", LoginRateLimitMiddleware(s.loginLimiter, s), s.handleLoginTOTP)
	s.engine.POST("/api/logout", s.handleLogout)
	s.engine.GET("/api/check-auth", s.handleCheckAuth)

	staticSub, subErr := fs.Sub(s.staticFS, "static")
	if subErr != nil {
		slog.Error("failed to open embedded static assets", "error", subErr)
		staticSub = embed.FS{}
	}
	// 登录/初始化页尚未认证，不能从受保护的 /static 加载脚本。脚本资源不
	// 含敏感信息，通过公开只读 /assets/<白名单文件名> 提供，供登录页、初始化页
	// 和已认证控制台共用；其余静态页仍走后端鉴权保护的 /static。
	s.engine.GET("/assets/:name", func(c *gin.Context) {
		name := c.Param("name")
		switch name {
		case "index.js", "login.js", "setup.js":
		default:
			c.Status(http.StatusNotFound)
			return
		}
		data, err := fs.ReadFile(staticSub, name)
		if err != nil {
			c.Status(http.StatusNotFound)
			return
		}
		c.Header("Cache-Control", "no-cache")
		c.Data(http.StatusOK, "application/javascript; charset=utf-8", data)
	})
	s.engine.GET("/login.html", func(c *gin.Context) {
		serveStaticHTML(c, staticSub, "login.html")
	})
	s.engine.GET("/setup.html", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		serveStaticHTML(c, staticSub, "setup.html")
	})

	protected := s.engine.Group("/")
	protected.Use(s.authMiddleware())
	{
		protected.GET("/api/clients", s.handleAPIClients)
		protected.GET("/api/clients/:id", s.handleAPIClientDetail)
		protected.GET("/api/client-tunnels/:client_id", s.handleAPIListClientTunnels)
		protected.POST("/api/tunnels", s.handleAPICreateTunnel)
		protected.GET("/api/clients/:id/whitelist", s.handleAPIGetWhitelist)
		protected.PUT("/api/clients/:id/whitelist", s.handleAPIUpdateWhitelist)
		protected.GET("/api/security/global-whitelist", s.handleAPIGetGlobalWhitelist)
		protected.PUT("/api/security/global-whitelist", s.handleAPIUpdateGlobalWhitelist)
		protected.GET("/api/security/blacklist", s.handleAPIGetBlacklist)
		protected.POST("/api/security/blacklist", s.handleAPIAddBlacklist)
		// 通配符而不是 :ip：自动拉黑的键是 IPv6 /64（形如 2001:db8::/64），
		// 带斜杠的键用 :ip 匹配不到，管理员就无法从面板解除聚合封禁。
		protected.DELETE("/api/security/blacklist/*ip", s.handleAPIRemoveBlacklist)
		protected.GET("/api/security/blacklist-threshold", s.handleAPIGetBlacklistThreshold)
		protected.PUT("/api/security/blacklist-threshold", s.handleAPIUpdateBlacklistThreshold)
		adminWrite := AdminWriteRateLimitMiddleware(s.adminWriteLimiter)
		protected.PUT("/api/admin/password", adminWrite, s.handleAPIChangeAdminPassword)
		protected.GET("/api/admin/totp", s.handleAPIGetTOTPStatus)
		protected.POST("/api/admin/totp/setup", adminWrite, s.handleAPITOTPSetup)
		protected.POST("/api/admin/totp/enable", adminWrite, s.handleAPITOTPEnable)
		protected.POST("/api/admin/totp/disable", adminWrite, s.handleAPITOTPDisable)
		protected.POST("/api/admin/totp/recover", adminWrite, s.handleAPITOTPRecover)
		protected.GET("/api/tunnels", s.handleAPIListTunnels)
		protected.GET("/api/tunnels/rates", s.handleAPIListTunnelRates)
		protected.GET("/api/tunnels/:tunnel_id", s.handleAPIGetTunnel)
		protected.GET("/api/tunnels/:tunnel_id/traffic", s.handleAPITunnelTraffic)
		protected.PUT("/api/tunnels/:tunnel_id", s.handleAPIUpdateTunnel)
		protected.DELETE("/api/tunnels/:tunnel_id", s.handleAPIDeleteTunnel)
		protected.POST("/api/tunnels/:tunnel_id/retry", s.handleAPIRetryTunnel)
		protected.GET("/api/port-status", s.handleAPIPortStatus)

		protected.GET("/api/devices", s.handleAPIListDevices)
		protected.GET("/api/devices/pending", s.handleAPIListPendingDevices)
		protected.POST("/api/devices/pending/:id/approve", s.handleAPIApproveDevice)
		protected.POST("/api/devices/pending/:id/deny", s.handleAPIDenyDevice)
		protected.DELETE("/api/devices/:id", s.handleAPIDeleteDevice)
		protected.PUT("/api/devices/:id/config", s.handleAPIUpdateDeviceConfig)
		protected.PUT("/api/devices/:id/regen-key", s.handleAPIRegenKey)
		protected.GET("/api/backup/status", s.handleAPIBackupStatus)
		protected.GET("/api/settings", s.handleAPIGetSettings)
		protected.PUT("/api/settings", s.handleAPIUpdateSettings)

		protected.StaticFS("/static", http.FS(staticSub))
		protected.GET("/", func(c *gin.Context) {
			serveStaticHTML(c, staticSub, "index.html")
		})
		if s.config.Swagger.Enabled {
			protected.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))
		}
	}
}

// serveStaticHTML 输出内嵌静态页。客户端接受 gzip 且存在构建期预压缩的
// .gz 副本时直接发压缩内容：三个页面在运行时压缩省不了多少 CPU，但省下的
// 上行带宽对面板所在的小口子很关键。
//
// .gz 是构建期产物（make static-gz 生成、随仓库提交、被 go:embed 打进
// 二进制），运行时不做压缩，也不缓存。副本缺失时静默回落原文——旧二进制
// 或改了页面忘记重新压缩的中间态都能正常出页，只是不省流量。
func serveStaticHTML(c *gin.Context, staticFS fs.FS, name string) {
	data, err := fs.ReadFile(staticFS, name)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.Header("Vary", "Accept-Encoding")
	if acceptsGzip(c.GetHeader("Accept-Encoding")) {
		if gz, err := fs.ReadFile(staticFS, name+".gz"); err == nil {
			c.Header("Content-Encoding", "gzip")
			c.Data(http.StatusOK, "text/html; charset=utf-8", gz)
			return
		}
	}
	c.Data(http.StatusOK, "text/html; charset=utf-8", data)
}

// acceptsGzip 判断 Accept-Encoding 是否接受 gzip：按逗号分项、剥掉参数，
// 显式 q=0 视为拒绝（浏览器不会这么发，代理和缓存会）。
func acceptsGzip(header string) bool {
	for _, item := range strings.Split(header, ",") {
		parts := strings.Split(item, ";")
		if !strings.EqualFold(strings.TrimSpace(parts[0]), "gzip") {
			continue
		}
		for _, param := range parts[1:] {
			key, value, ok := strings.Cut(strings.TrimSpace(param), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(key), "q") {
				continue
			}
			if q, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil && q <= 0 {
				return false
			}
		}
		return true
	}
	return false
}

func (s *Server) Start() error {
	s.lifecycleMu.Lock()
	if s.stopped {
		s.lifecycleMu.Unlock()
		return nil
	}
	if s.dataLock == nil {
		lock, lockErr := common.TryLockFile(filepath.Join(s.config.DataDir(), ".lock"))
		if lockErr != nil {
			s.lifecycleMu.Unlock()
			if errors.Is(lockErr, common.ErrLockBusy) {
				return fmt.Errorf("another goremote-server is already using the data dir %s (data/.lock is held); stop it before starting a second instance or restoring a backup", s.config.DataDir())
			}
			return lockErr
		}
		s.dataLock = lock
	}
	slog.Info("server starting", "addr", s.Addr)
	auditSystem(auditEventServerStart, "server", "start", "ok", "",
		slog.String("addr", s.Addr), slog.String("version", common.BuildVersion()))

	// 代理配置必须在启动时校验：解析失败还继续跑，会静默退化成「不信任任何代理」，
	// 反代部署下所有请求塌成一个 IP——按 IP 的限流、失败池、自动拉黑全部打在代理上，
	// challenge 的 IP 绑定也同时失效。所以这里直接中止启动。
	gin.SetMode(gin.ReleaseMode)
	s.engine = gin.New()
	effectiveProxies, perr := configureTrustedProxies(s.engine, s.config.Security.TrustedProxies)
	if perr != nil {
		s.releaseDataLock()
		s.lifecycleMu.Unlock()
		return perr
	}
	if len(effectiveProxies) > 0 {
		slog.Info("trusted proxies configured", "proxies", effectiveProxies)
	}

	// 两步验证的密钥只在 state 加密区里才真正加密；没配密钥时是 0600 明文文件，
	// 每次启动都要显式提醒，不能静默降级。
	if totpCfg := s.stateStore.TOTPConfig(); totpCfg.Enabled() && !s.stateStore.EncryptionEnabled() {
		slog.Warn("admin TOTP is enabled but state encryption is disabled; the TOTP secret is stored in plaintext in server-state.json (mode 0600). Set GOREMOTE_STATE_KEY or --state-key-file to move it into the encrypted state blob")
	}
	// 密钥损坏时所有二次验证都会 fail closed；启动就要喊一声，否则登录会表现成
	// 「验证已过期 / 动态码错误」，排查方向完全是错的。
	if err := s.adminAuth.TOTPSelfCheck(); err != nil {
		slog.Warn("admin TOTP configuration is corrupt; every two-factor login will be rejected until TOTP is reset via recovery code", "error", err)
	}
	if s.setupMgr.NeedsSetup() {
		if token := s.setupMgr.Token(); token != "" {
			slog.Warn("首次初始化令牌（仅用于首次初始化，30 分钟内有效，用一次即废）",
				"token", token,
				"expires_at", s.setupMgr.TokenExpiresAt().Format(time.RFC3339))
			if len(s.config.Security.TrustedProxies) == 0 {
				slog.Info("也可以从服务器本机 loopback 打开 /setup.html 初始化，免令牌（例如 ssh -L 8080:127.0.0.1:8080）")
			} else {
				slog.Info("已配置 --trusted-proxies，loopback 免令牌已关闭；请使用上面的初始化令牌完成向导")
			}
		} else if len(s.config.Security.TrustedProxies) == 0 {
			slog.Warn("首次初始化令牌生成失败，只允许从服务器本机 loopback 完成初始化")
		} else {
			slog.Error("首次初始化令牌生成失败且已配置 --trusted-proxies：当前没有任何可用的初始化入口，检查随机源后重启")
		}
	}
	if !s.tlsEnabled && !isLoopbackHost(s.config.Server.Host) {
		slog.Warn("server listens on a non-loopback interface without TLS; admin cookies and control traffic are sent in plaintext")
	}

	s.stateStore.StartSyncLoop()
	if s.tunnelManager != nil {
		s.tunnelManager.StartRateTracker()
	}

	// 待审批记录不会自行过期，启动时先清一遍超过 TTL 的申请：否则一次
	// 占用会一直挡住 256 条的准入表，直到管理员手工逐条拒绝。
	s.deviceMgr.SweepExpiredPending(time.Now())

	s.registerRoutes()

	s.wg.Add(1)
	go s.startHeartbeatChecker()

	s.httpSrv = s.newHTTPServer()
	s.lifecycleMu.Unlock()

	var err error
	if s.tlsEnabled {
		slog.Info("server starting with TLS", "cert", s.tlsCert)
		err = s.httpSrv.ListenAndServeTLS(s.tlsCert, s.tlsKey)
	} else {
		err = s.httpSrv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	// 监听失败（端口占用、证书配置错误等）不能把已启动的后台协程与数据目录
	// 锁留给进程：统一走 Stop 清理，再返回原始错误。
	_ = s.Stop()
	return err
}

// advertisedCaps 是服务端支持的能力位。本阶段没有按 cap 门控的可选字段，
// 但声明本身已经有用：agent 侧能据此判断「对面是不是认识将来的可选字段」。
func (s *Server) advertisedCaps() []string {
	return []string{common.CapObservability, common.CapTunnelSeqV3, common.CapKeyFresh}
}

func (s *Server) publicOrigin() string {
	if s == nil || s.config == nil {
		return ""
	}
	return s.config.Security.PublicOrigin
}

func (s *Server) publicOriginIsHTTPS() bool {
	return strings.HasPrefix(s.publicOrigin(), "https://")
}

// recordAgentBuild 把握手带上来的 agent 版本写进设备记录。
//
// 两个约束：
//   - 只写非空值：老 agent 不带参数，不能把已经记下的版本清空（那会让面板从
//     「v2.8.0」退回「未知」，看起来像设备降级了）；
//   - 只在值变化时写：设备每次重连都写会让 state 每 3 秒全量落盘一次。
func (s *Server) recordAgentBuild(client *Client) {
	if client == nil || client.ClientID == "" {
		return
	}
	version, commit := client.agentVersion, client.agentCommit
	if version == "" && commit == "" {
		return
	}
	if s.stateStore == nil {
		return
	}
	device := s.stateStore.GetDeviceByID(client.ClientID)
	if device == nil {
		return
	}
	if device.AgentVersion == version && device.AgentCommit == commit {
		return
	}
	s.stateStore.UpdateDevice(client.ClientID, func(device *DeviceState) {
		if version != "" {
			device.AgentVersion = version
		}
		if commit != "" {
			device.AgentCommit = commit
		}
	})
}

// cleanReportedVersion 清洗对端上报的版本串；缺失或全非法时返回空串
// （空 = 未知，不等于「很旧」，也不会被标黄）。
func cleanReportedVersion(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	sanitized := buildinfo.Sanitize(raw)
	if sanitized == buildinfo.Unknown {
		return ""
	}
	return sanitized
}

// dataLockHeld 报告 data/.lock 是否已被本实例持住。
//
// 等「服务已经持锁」的调用方必须读这个，不能用 common.TryLockFile 去试探：
// 试探本身会抢锁，一旦正好撞上 Start 里的取锁，Start 就以 lock busy 直接失败、
// 再也不去持锁，等待方最后只能看到「10 秒没拿到锁」——真实原因被藏掉。
func (s *Server) dataLockHeld() bool {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	return s.dataLock != nil
}

// releaseDataLock 幂等释放 data/.lock。任何一条启动失败路径都必须走到这里，
// 否则同一进程内重试启动会撞上自己留下的锁。
func (s *Server) releaseDataLock() {
	if s.dataLock == nil {
		return
	}
	lock := s.dataLock
	s.dataLock = nil
	if err := lock.Release(); err != nil {
		slog.Warn("failed to release the data directory lock", "error", err)
	}
}

// configureTrustedProxies 校验并应用 --trusted-proxies；空列表等于不信任任何代理。
// 解析失败必须让启动失败——静默降级会毁掉按 IP 的限流、失败池和 challenge 绑定。
func configureTrustedProxies(engine *gin.Engine, proxies []string) ([]string, error) {
	cleaned := make([]string, 0, len(proxies))
	for _, proxy := range proxies {
		if trimmed := strings.TrimSpace(proxy); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		cleaned = nil
	}
	if err := engine.SetTrustedProxies(cleaned); err != nil {
		return nil, fmt.Errorf("invalid --trusted-proxies %q: %w", strings.Join(cleaned, ","), err)
	}
	return normalizedProxyList(cleaned), nil
}

// normalizedProxyList 按 gin 的口径展示生效的代理地址：裸 IP 补 /32 或 /128，
// CIDR 用网络地址（10.1.2.3/8 → 10.0.0.0/8），日志里看到的就是实际匹配用的网段。
func normalizedProxyList(proxies []string) []string {
	if len(proxies) == 0 {
		return nil
	}
	out := make([]string, 0, len(proxies))
	for _, proxy := range proxies {
		if !strings.Contains(proxy, "/") {
			if ip := net.ParseIP(proxy); ip != nil {
				if ip.To4() != nil {
					out = append(out, proxy+"/32")
				} else {
					out = append(out, proxy+"/128")
				}
				continue
			}
			out = append(out, proxy)
			continue
		}
		if _, network, err := net.ParseCIDR(proxy); err == nil {
			out = append(out, network.String())
			continue
		}
		out = append(out, proxy)
	}
	return out
}

func (s *Server) newHTTPServer() *http.Server {
	srv := &http.Server{
		Addr:              s.Addr,
		Handler:           s.engine,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    httpMaxHeaderBytes,
	}
	if s.tlsEnabled {
		srv.TLSConfig = common.SecureTLSConfig()
	}
	return srv
}

func (s *Server) trackConn(client *Client) {
	s.connsMu.Lock()
	if s.conns == nil {
		s.conns = make(map[*Client]struct{})
	}
	s.conns[client] = struct{}{}
	s.connsMu.Unlock()
}

func (s *Server) untrackConn(client *Client) {
	s.connsMu.Lock()
	delete(s.conns, client)
	s.connsMu.Unlock()
}

func (s *Server) snapshotAllConns() []*Client {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	out := make([]*Client, 0, len(s.conns))
	for client := range s.conns {
		out = append(out, client)
	}
	return out
}

func (s *Server) Stop() error {
	s.stopOnce.Do(func() {
		s.lifecycleMu.Lock()
		s.stopped = true
		s.stoppedFlag.Store(true)
		slog.Info("server stopping")
		auditSystem(auditEventServerStop, "server", "stop", "ok", "",
			slog.String("version", common.BuildVersion()))
		close(s.stopCh)
		httpSrv := s.httpSrv
		s.lifecycleMu.Unlock()

		// 1) 先停止接入并等待 in-flight HTTP handler 退出。此前 stoppedFlag 已
		// 置位，新请求在中间件层直接 503，不会在最终落盘后再改状态。
		if httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			s.stopErr = httpSrv.Shutdown(ctx)
			cancel()
			waitGroupTimeout(&s.httpWG, 2*time.Second)
		}

		// 2) 记录在线设备断线与隧道断开时刻（必须在 CloseAll 清空内存之前）。
		shutdownAt := time.Now()
		onlineClients := s.clients.List()
		for _, client := range onlineClients {
			client.markDisconnectReason(disconnectReasonServerShutdown)
			if client.ClientID != "" {
				if s.stateStore != nil {
					s.stateStore.RecordDeviceDisconnect(client.ClientID, disconnectReasonServerShutdown, shutdownAt)
				}
				// 关闭连接后 readLoop 的 defer 还会跑一次，这里先打标让它跳过，
				// 否则关机会被记成两条。
				client.markShutdownRecorded()
			}
		}
		if s.tunnelManager != nil {
			s.tunnelManager.MarkAllDisconnected(shutdownAt)
		}

		// 3) 关闭隧道与所有已升级的 WS 连接（含尚未注册/pending 的连接），
		// 并等待连接协程退出，避免它们在最终落盘后继续改状态。
		if s.tunnelManager != nil {
			s.tunnelManager.CloseAll()
		}
		allConns := s.snapshotAllConns()
		for _, client := range allConns {
			closeClientConn(client)
		}
		if s.deviceMgr != nil {
			s.deviceMgr.CloseAllPendingConns()
		}
		waitGroupTimeout(&s.connWG, 3*time.Second)
		s.clients.RemoveAll()

		// 4) 停止后台落盘协程后再做最终 Save，确保关闭期间的修改也持久化。
		if s.stateStore != nil {
			s.stateStore.Stop()
			if err := s.stateStore.Save(); err != nil {
				slog.Error("failed to persist final shutdown state", "error", err)
			}
		}
		s.wg.Wait()

		if s.loginLimiter != nil {
			s.loginLimiter.Stop()
		}
		if s.setupLimiter != nil {
			s.setupLimiter.Stop()
		}
		if s.adminWriteLimiter != nil {
			s.adminWriteLimiter.Stop()
		}
		if s.connLimiter != nil {
			s.connLimiter.Stop()
		}
		if s.portLimiter != nil {
			s.portLimiter.Stop()
		}
		if s.blacklist != nil {
			s.blacklist.Stop()
		}

		// 最后才放锁：进程退出的那一刻之前，恢复命令都不该认为数据目录空闲。
		s.lifecycleMu.Lock()
		s.releaseDataLock()
		s.lifecycleMu.Unlock()
	})
	return s.stopErr
}

func waitGroupTimeout(wg *sync.WaitGroup, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		slog.Warn("timed out waiting for goroutines during shutdown", "timeout", timeout)
	}
}

func (s *Server) handleConn(c *gin.Context) {
	// proto 协商位：声明 ?proto=2 才回 X-Goremote-Proto；AAD 开关打开时
	// 再回 X-Goremote-AAD: 1，agent 见到它才发 v2 帧。老 agent 不带 query，
	// 全程 v1。
	protoVersion := parseClientProto(c.Query("proto"))
	aadEnabled := protoVersion >= 2 && s.config != nil && s.config.Tunnel.AAD
	// 版本与能力位只走握手参数，不进任何 JSON 消息：老端对未知 query 参数
	// 天然忽略，对未知 JSON 字段则会直接拒收（全仓严格解码）。
	agentVersion := cleanReportedVersion(c.Query("ver"))
	agentCommit := cleanReportedVersion(c.Query("commit"))
	agentCaps := common.ParseCaps(c.Query("caps"))
	serverCaps := common.FormatCaps(s.advertisedCaps())
	var responseHeader http.Header
	if protoVersion >= 2 {
		responseHeader = http.Header{"X-Goremote-Proto": []string{"2"}}
		if aadEnabled {
			responseHeader.Set("X-Goremote-AAD", "1")
		}
		// 能力位跟着 proto=2 一起下发：没声明 proto 的老 agent 收到的是与
		// 改动前逐字节相同的 101，不新增任何它不认识的响应头。
		if serverCaps != "" {
			responseHeader.Set("X-Goremote-Caps", serverCaps)
		}
	}
	conn, err := s.upgrader.Upgrade(c.Writer, c.Request, responseHeader)
	if err != nil {
		slog.Error("failed to upgrade connection", "error", err)
		return
	}
	conn.SetReadLimit(common.MaxWebSocketMessageSize)

	remoteAddr := c.Request.RemoteAddr
	seqEnabled := aadEnabled && common.HasCap(agentCaps, common.CapTunnelSeqV3)
	slog.Debug("connection opened",
		"remote", remoteAddr,
		"proto", protoVersion,
		"agent_version", agentVersion,
		"agent_commit", agentCommit,
		"caps", common.FormatCaps(agentCaps),
		"server_caps", serverCaps)

	client := &Client{
		Conn:         conn,
		RemoteAddr:   remoteAddr,
		RemoteIP:     c.ClientIP(),
		protoVersion: protoVersion,
		aadEnabled:   aadEnabled,
		seqEnabled:   seqEnabled,
		agentVersion: agentVersion,
		agentCommit:  agentCommit,
		caps:         agentCaps,
	}

	// 跟踪每一条升级后的连接（包括未注册/pending 的连接），Stop 时统一关闭
	// 并等待其协程退出；此前只跟踪已注册 clients，关闭期间仍可能有新 WS 进入。
	client.StartWriter()
	s.connWG.Add(1)
	s.trackConn(client)
	handedOff := false
	cleanup := func() {
		s.connWG.Done()
		s.untrackConn(client)
		closeClientConn(client)
	}
	defer func() {
		if !handedOff {
			cleanup()
		}
	}()

	var lastDeadline time.Time
	for {
		armWSReadDeadline(conn, &lastDeadline, 30*time.Second)
		msg, err := readWSMessage(conn)
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				slog.Warn("connection error", "error", err)
			}
			s.deviceMgr.RemovePendingConnIfMatch(client.ClientID, client)
			break
		}

		if err := s.handler.Handle(client, msg); err != nil {
			slog.Error("failed to handle message",
				"type", msg.Type,
				"error", err)
		}

		if msg.Type == "register" && client.ClientID != "" {
			var payload common.RegisterPayload
			if err := common.DecodeStrictJSON(msg.Payload, &payload); err == nil {
				if payload.ReAuth {
					device := s.stateStore.GetDeviceByID(client.ClientID)
					if device != nil && device.Status == deviceStatusAuthorized {
						handedOff = true
						go func() {
							defer cleanup()
							s.readLoop(client)
						}()
						return
					}
				}
			}

			pendingConn, ok := s.deviceMgr.GetPendingConn(client.ClientID)
			if ok && pendingConn.Client == client {
				handedOff = true
				go func() {
					defer cleanup()
					s.pendingLoop(client)
				}()
				return
			}
		}

		// 走到这里说明这条连接既没有进入工作态也没有挂到 pending：
		// 关闭连接，不能让它继续在未授权状态下读消息/回 pong。
		slog.Debug("closing unregistered connection", "remote", remoteAddr)
		break
	}

	slog.Debug("connection closed", "remote", remoteAddr)
}

func (s *Server) pendingLoop(client *Client) {
	defer func() {
		s.deviceMgr.RemovePendingConnIfMatch(client.ClientID, client)
		client.Conn.Close()
	}()

	pendingTimeout := s.connectionReadTimeout()
	var lastDeadline time.Time
	for {
		armWSReadDeadline(client.Conn, &lastDeadline, pendingTimeout)
		msg, err := readWSMessage(client.Conn)
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				slog.Warn("pending connection error", "client_id", client.ClientID, "error", err)
			}
			return
		}

		if msg.Type == "ping" {
			client.WriteJSON(common.Message{Type: "pong"})
		}

		device := s.stateStore.GetDeviceByID(client.ClientID)
		if device != nil && device.Status == deviceStatusAuthorized {
			slog.Info("device approved, transition to working state",
				"client_id", client.ClientID)
			s.deviceMgr.DetachPendingConnIfMatch(client.ClientID, client)
			if s.tunnelManager != nil {
				s.tunnelManager.DetachClient(client.ClientID, client)
			}
			okPayload, err := s.handler.registerOKPayloadForDevice(device, client)
			if err != nil {
				slog.Error("failed to prepare register_ok", "client_id", client.ClientID, "error", err)
				return
			}
			s.applyClientEncryption(client, client.ClientID, s.deviceEncryptionActive(device))
			if err := s.sendRegisterOK(client, okPayload); err != nil {
				// 未确认 register_ok 写成功就不能进入工作态：保持连接关闭，
				// 让 agent 重连 reauth 重新下发 register_ok。
				slog.Warn("failed to send register_ok on approval; closing connection",
					"client_id", client.ClientID, "error", err)
				return
			}
			if !client.registerOKWritten.Load() {
				slog.Warn("register_ok was not confirmed written; closing connection",
					"client_id", client.ClientID)
				return
			}
			s.clients.Add(client)
			// 与删除设备并发：加入 clients 后再确认设备仍在。
			if fresh := s.stateStore.GetDeviceByID(client.ClientID); fresh == nil || fresh.Status != deviceStatusAuthorized {
				s.clients.RemoveIfMatch(client.ClientID, client)
				slog.Info("device removed while approving; closing connection", "client_id", client.ClientID)
				return
			}
			s.recordAgentBuild(client)
			s.scheduleTunnelRestore(client)
			s.readLoop(client)
			return
		}
		if device == nil {
			slog.Info("device removed while pending", "client_id", client.ClientID)
			return
		}
	}
}

// scheduleTunnelRestore 在 register_ok 写成功之后调度一次定义重放。
// 每个连接只调度一次；restore 是异步的，握手路径只多一次 goroutine 调度。
func (s *Server) scheduleTunnelRestore(client *Client) {
	if s.tunnelManager == nil || client == nil {
		return
	}
	// 结构性约束：没有 register_ok 写成功就不允许重放。调用点顺序错了
	// （例如先调度后写）会在这里被挡住，而不是让 agent 静默丢消息。
	if !client.registerOKWritten.Load() {
		slog.Error("refusing to restore tunnels before register_ok was written", "client_id", client.ClientID)
		return
	}
	if !client.markTunnelRestoreScheduled() {
		return
	}
	go s.tunnelManager.RestoreClient(client)
}

func (s *Server) readLoop(client *Client) {
	var readErr error
	defer func() {
		if client.ClientID != "" {
			// 先摘连接再解绑：反过来会给并发的 restore 留一个“设备仍在线”
			// 的窗口，迟到的 rebind 会留下没有主人的 listener。
			if s.clients.RemoveIfMatch(client.ClientID, client) {
				if s.tunnelManager != nil {
					// 断开只解绑：定义与端口保留，重连后按原端口恢复。
					s.tunnelManager.DetachClient(client.ClientID, client)
				}
				reason := s.recordDisconnect(client, readErr)
				slog.Info("client disconnected", "client_id", client.ClientID, "reason", reason)
			} else {
				slog.Debug("stale client connection closed", "client_id", client.ClientID)
			}
		}
		client.Conn.Close()
	}()

	readTimeout := s.connectionReadTimeout()
	var lastDeadline time.Time
	for {
		armWSReadDeadline(client.Conn, &lastDeadline, readTimeout)
		msg, err := readWSMessage(client.Conn)
		if err != nil {
			readErr = err
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				slog.Warn("connection error", "client_id", client.ClientID, "error", err)
			}
			return
		}

		if !s.clients.TouchIfMatch(client.ClientID, client) {
			slog.Debug("stale client connection dropped", "client_id", client.ClientID)
			return
		}

		// 审批接口与 pending 循环可能同时到达 register_ok 成功的时刻：pending
		// 循环当时可能还没看到写成功而被闸门拒绝。下一条消息（心跳）上补一次
		// 调度，保证“设备一直在线但定义永远不恢复”不会发生。
		if client.registerOKWritten.Load() && !client.tunnelRestoreScheduled.Load() {
			s.scheduleTunnelRestore(client)
		}

		if err := s.handler.Handle(client, msg); err != nil {
			slog.Error("failed to handle message",
				"client_id", client.ClientID,
				"type", msg.Type,
				"error", err)
			if errors.Is(err, common.ErrTunnelAADRequired) || errors.Is(err, common.ErrTunnelAADUnexpected) ||
				errors.Is(err, common.ErrTunnelFrameSequence) {
				// 帧版本/序号/协商不一致：可能是降级/重放攻击或对端状态错乱，断开重连。
				slog.Warn("closing connection: tunnel frame AAD negotiation violated",
					"client_id", client.ClientID)
				return
			}
		}
	}
}

// armWSReadDeadline 按 timeout/4 的节奏节流刷新读超时：数据面每帧都调用
// SetReadDeadline 会反复进入 runtime netpoll，成为高包率下的固定开销。
func armWSReadDeadline(conn *websocket.Conn, last *time.Time, timeout time.Duration) {
	now := time.Now()
	step := timeout / 4
	if step < time.Second {
		step = time.Second
	}
	if last == nil || last.IsZero() || now.Sub(*last) >= step {
		_ = conn.SetReadDeadline(now.Add(timeout))
		*last = now
	}
}

func readWSMessage(conn *websocket.Conn) (*common.Message, error) {
	messageType, data, err := common.ReadWSMessage(conn)
	if err != nil {
		return nil, err
	}

	switch messageType {
	case websocket.TextMessage:
		var msg common.Message
		if err := common.DecodeStrictJSON(data, &msg); err != nil {
			return nil, err
		}
		return &msg, nil
	case websocket.BinaryMessage:
		payload, err := common.DecodeBinaryTunnelDataFrame(data)
		if err != nil {
			return nil, err
		}
		return &common.Message{Type: "tunnel_data_bin", BinaryData: payload}, nil
	default:
		return nil, fmt.Errorf("unsupported websocket message type: %d", messageType)
	}
}

// @Summary 健康检查
// @Description 返回 status（ok/degraded）、最近落盘时间、隧道状态分桶计数与在线设备数。
// @Tags health
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /health [get]
// handleHealth 返回真实摘要，而不是常量 200。
//
// 永远回 200：外部探测把非 2xx 当「实例挂了」，而 degraded 的实例仍然在服务
// （比如某条隧道端口被占，其余隧道照常转发）。异常用 status 字段表达。
//
// degraded 的三个条件（任一命中）：
//   - 落盘不健康：最近一次写盘失败还没被覆盖，或有未落盘的改动超过 30 秒；
//   - 有「定义在但没绑上」的隧道（apply_failed / port_conflict / out_of_range）；
//   - 配了设备但一台都不在线。
func (s *Server) handleHealth(c *gin.Context) {
	lastPersistOK, persistHealthy := s.stateStore.PersistStatus()

	counts := TunnelCounts{}
	if s.tunnelManager != nil {
		counts = s.tunnelManager.CountByStatus()
	}
	onlineDevices := s.clients.Count()
	// 只数「已授权」的设备，且不克隆全量快照：待审批设备还没接入，不该让一个
	// 只有待审批设备的新实例显示 degraded；/health 又会被外部高频轮询。
	authorizedDevices := s.stateStore.CountDevicesByStatus(deviceStatusAuthorized)

	degraded := !persistHealthy || counts.Failed > 0 || (authorizedDevices > 0 && onlineDevices == 0)
	status := "ok"
	if degraded {
		status = "degraded"
	}

	lastPersist := ""
	if !lastPersistOK.IsZero() {
		lastPersist = lastPersistOK.Format(time.RFC3339)
	}
	c.JSON(http.StatusOK, gin.H{
		"status":                 status,
		"last_persist_ok":        lastPersist,
		"active_tunnels":         counts.Active,
		"waiting_device_tunnels": counts.WaitingDevice,
		"apply_failed_tunnels":   counts.Failed,
		"online_devices":         onlineDevices,
	})
}

func (s *Server) startHeartbeatChecker() {
	defer s.wg.Done()

	timer := time.NewTimer(s.heartbeatPeriodDuration())
	defer timer.Stop()

	for {
		select {
		case <-timer.C:
			s.checkClientsTimeout(s.heartbeatTimeoutDuration())
			s.deviceMgr.SweepExpiredPending(time.Now())
			timer.Reset(s.heartbeatPeriodDuration())
		case <-s.stopCh:
			return
		}
	}
}

func (s *Server) heartbeatPeriodDuration() time.Duration {
	ns := s.heartbeatPeriod.Load()
	if ns <= 0 {
		return 30 * time.Second
	}
	return time.Duration(ns)
}

func (s *Server) heartbeatTimeoutDuration() time.Duration {
	ns := s.heartbeatTimeout.Load()
	if ns <= 0 {
		return 90 * time.Second
	}
	return time.Duration(ns)
}

func (s *Server) connectionReadTimeout() time.Duration {
	timeout := s.heartbeatTimeoutDuration()
	if timeout < minConnectionReadTimeout {
		return minConnectionReadTimeout
	}
	return timeout
}

// recordDisconnect 记录一次设备断开并返回记下的原因。
//
// Stop 已经替这条连接记过 server_shutdown 时不再写第二条：关闭连接后读循环的
// defer 仍会跑到这里，而 RemoveIfMatch 在 RemoveAll 之前可能还是成功的——不跳过
// 的话每次发版断连次数都会翻倍。
func (s *Server) recordDisconnect(client *Client, readErr error) string {
	reason := client.disconnectReasonValue()
	if reason == "" {
		reason = classifyDisconnectError(readErr)
	}
	if client.shutdownAlreadyRecorded() {
		return reason
	}
	if s.stateStore != nil {
		s.stateStore.RecordDeviceDisconnect(client.ClientID, reason, time.Now())
	}
	return reason
}

// classifyDisconnectError 把读循环的退出错误映射成面板契约里的原因值。
// 服务端主动关闭的两种情况（心跳超时 / 服务端关闭）由关闭方直接标注，不走这里。
func classifyDisconnectError(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return disconnectReasonReadTimeout
	}
	return disconnectReasonUnknown
}

func (s *Server) checkClientsTimeout(timeout time.Duration) {
	now := time.Now()
	s.clients.mu.RLock()
	var toClose []*Client
	for _, client := range s.clients.clients {
		if now.Sub(client.lastPingTime()) > timeout {
			toClose = append(toClose, client)
		}
	}
	s.clients.mu.RUnlock()

	// 锁内只收集：日志与 Close 都是 I/O，放在 clients.mu 里会挡住
	// 心跳 Touch 和其他连接操作。
	for _, client := range toClose {
		slog.Warn("client heartbeat timeout", "client_id", client.ClientID)
		client.markDisconnectReason(disconnectReasonHeartbeatTimeout)
		client.Conn.Close()
	}
}

func (s *Server) GetGlobalWhitelist() []string {
	settings := s.stateStore.GetSettings()
	return settings.GlobalWhitelist
}

func (s *Server) SetGlobalWhitelist(ips []string) error {
	deduped := deduplicateIPs(ips)
	return s.UpdateSettings(func(st *ServerSettings) {
		st.GlobalWhitelist = deduped
	})
}

// UpdateSettings 串行化「修改设置 → 同步落盘 → 应用运行时配置」，失败时不
// 应用、不返回成功；避免两个并发设置请求互相覆盖或在落盘失败后仍生效。
func (s *Server) UpdateSettings(fn func(*ServerSettings)) error {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	if err := s.stateStore.UpdateSettingsSync(fn); err != nil {
		return err
	}
	s.applyRuntimeSettings(s.stateStore.GetSettings())
	return nil
}

func (s *Server) applyRuntimeSettings(settings ServerSettings) {
	if s.tunnelManager != nil {
		s.tunnelManager.SetPortRange(settings.PortRangeStart, settings.PortRangeEnd)
	}
	if s.loginLimiter != nil {
		s.loginLimiter.SetLimit(settings.LoginRateLimit)
	}
	if s.connLimiter != nil {
		s.connLimiter.SetLimit(settings.MaxConnPerMin)
	}
	if s.portLimiter != nil {
		// 防御性 clamp：手改 state 或旧前端写进来的 0 会让 SetLimit(0) 清空计数表
		// 并全放行，等于把公网侧限流静默关掉。
		s.portLimiter.SetLimit(clampExternalConnPerMin(settings.ExternalConnPerMin))
	}
	if s.blacklist != nil {
		s.blacklist.SetThreshold(settings.BlacklistThreshold)
	}
	s.maxBodyBytes.Store(maxBodySizeBytes(settings.MaxBodySizeMB))
	s.globalWhitelist.Store(newIPMatcher(settings.GlobalWhitelist))

	heartbeatPeriod := time.Duration(settings.HeartbeatInterval) * time.Second
	if heartbeatPeriod <= 0 {
		heartbeatPeriod = 30 * time.Second
	}
	heartbeatTimeout := time.Duration(settings.HeartbeatTimeout) * time.Second
	if heartbeatTimeout <= 0 {
		heartbeatTimeout = 90 * time.Second
	}
	s.heartbeatPeriod.Store(int64(heartbeatPeriod))
	s.heartbeatTimeout.Store(int64(heartbeatTimeout))
}

func (s *Server) deviceEncryptionActive(device *DeviceState) bool {
	if device == nil || !device.EncEnabled || device.EncKey == "" || device.DeviceDHPubkey == "" {
		return false
	}
	return s.cryptoMgr != nil && s.cryptoMgr.HasKey(device.ID)
}

func (s *Server) applyClientEncryption(client *Client, deviceID string, enabled bool) {
	if client == nil {
		return
	}
	if !enabled {
		client.SetEncryptionContext(false, nil)
		return
	}
	var ctx *common.CryptoContext
	if s.cryptoMgr != nil {
		ctx = s.cryptoMgr.ContextFor(deviceID)
	}
	client.SetEncryptionContext(ctx != nil, ctx)
}

// decryptTunnelBytes 解密一帧。aad 为 nil 表示 v1 帧；v2/v3 帧必须传入
// 解码得到的帧头，否则 GCM 认证必然失败。优先原地解密（零新分配）。
func (s *Server) decryptTunnelBytes(client *Client, data, aad []byte) ([]byte, error) {
	if client == nil || !client.EncryptionEnabled() {
		return data, nil
	}
	ctx := client.cryptoContext()
	if ctx == nil {
		if s.cryptoMgr == nil {
			return nil, fmt.Errorf("encryption manager is not initialized")
		}
		ctx = s.cryptoMgr.ContextFor(client.ClientID)
		if ctx == nil {
			return nil, fmt.Errorf("encryption key not found for client: %s", client.ClientID)
		}
	}
	return ctx.DecryptInPlaceAAD(data, aad)
}

func (s *Server) IsGloballyWhitelisted(ip string) bool {
	return s.globalWhitelist.Load().Match(ip)
}

func (s *Server) buildOriginChecker(allowedOrigins []string) func(r *http.Request) bool {
	if len(allowedOrigins) == 0 {
		slog.Warn("no allowed_origins configured, rejecting browser WebSocket origins by default")
		return func(r *http.Request) bool {
			return r.Header.Get("Origin") == ""
		}
	}

	originSet := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		normalized, ok := normalizeOrigin(o)
		if !ok {
			slog.Warn("ignoring invalid allowed origin", "origin", o)
			continue
		}
		originSet[normalized] = true
	}

	return func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true
		}

		normalized, ok := normalizeOrigin(origin)
		if !ok {
			slog.Warn("invalid Origin header", "origin", origin)
			return false
		}

		if originSet[normalized] {
			return true
		}

		slog.Warn("WebSocket origin denied", "origin", origin)
		return false
	}
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func normalizeOrigin(raw string) (string, bool) {
	raw = strings.TrimRight(strings.TrimSpace(strings.ToLower(raw)), "/")
	if raw == "" {
		return "", false
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	return u.Scheme + "://" + u.Host, true
}

func generateUUID() string {
	return uuid.New().String()
}

func deduplicateIPs(ips []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(ips))
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		result = append(result, ip)
	}
	return result
}
