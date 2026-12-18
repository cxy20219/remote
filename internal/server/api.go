package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"goremote/internal/buildinfo"
	"goremote/internal/common"
)

// @Summary 管理员登录
// @Description 第一步：校验密码。启用两步验证时返回 challenge，进入 /api/login/totp；否则直接下发会话 Cookie。请求体字段：password。
// @Tags auth
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 429 {object} map[string]interface{}
// @Router /api/login [post]
func (s *Server) handleLogin(c *gin.Context) {
	var req struct {
		Password string `json:"password"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}

	if err := s.adminAuth.Login(c.ClientIP(), req.Password); err != nil {
		if errors.Is(err, ErrAdminLoginLocked) {
			s.setAuthRetryAfter(c)
			auditRequest(c, auditEventAdminLoginFailed, "admin", "login", "denied", "locked")
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "admin login temporarily locked"})
			return
		}
		auditRequest(c, auditEventAdminLoginFailed, "admin", "login", "denied", "bad_password")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid password"})
		return
	}

	// 密码正确但启用了两步验证：签发一次性挑战，不发会话。
	if s.adminAuth.TOTPEnabled() {
		// 密钥损坏时仍然发挑战：第二步可以用恢复码登录（唯一的自助出口）。
		// 只是把 recovery_only 标出来，前端据此直接提示「请用恢复码」。
		recoveryOnly := s.adminAuth.TOTPSelfCheck() != nil
		if recoveryOnly {
			slog.Error("admin totp configuration is corrupt; only recovery codes can complete login")
		}
		challenge, err := s.adminAuth.BeginTOTPChallenge(c.ClientIP())
		if err != nil {
			slog.Error("failed to create totp challenge", "error", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to start two-factor authentication"})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"status":        "totp_required",
			"challenge":     challenge,
			"expires_in":    int(totpChallengeTTL / time.Second),
			"recovery_only": recoveryOnly,
		})
		return
	}

	// 未启用 TOTP 时密码就是完整认证，此时才清零失败池。
	s.adminAuth.ClearFullAuthFailures(c.ClientIP())
	token := s.issueAdminSession(c)
	if token == "" {
		auditRequestSession(c, "", auditEventAdminLogin, "admin", "login", "failed", "session_issue_failed")
		return
	}
	auditRequestSession(c, auditFingerprint(token), auditEventAdminLogin, "admin", "login", "ok", "",
		slog.String("factors", "password"))
}

// @Summary 两步验证登录
// @Description 第二步：用 challenge 与动态码换取正式会话。请求体字段：challenge、code。
// @Tags auth
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 429 {object} map[string]interface{}
// @Router /api/login/totp [post]
// handleLoginTOTP 是两步登录的第二步：用挑战换正式会话。
func (s *Server) handleLoginTOTP(c *gin.Context) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}
	if req.Challenge == "" || strings.TrimSpace(req.Code) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "challenge and code are required"})
		return
	}

	err := s.adminAuth.VerifyTOTPChallenge(c.ClientIP(), req.Challenge, req.Code)
	switch {
	case err == nil:
		token := s.issueAdminSession(c)
		if token == "" {
			auditRequestSession(c, "", auditEventAdminLogin, "admin", "login", "failed", "session_issue_failed")
			break
		}
		auditRequestSession(c, auditFingerprint(token), auditEventAdminLogin, "admin", "login", "ok", "",
			slog.String("factors", "password+totp"))
	case errors.Is(err, ErrAdminLoginLocked):
		s.setAuthRetryAfter(c)
		auditRequest(c, auditEventAdminLoginFailed, "admin", "login", "denied", "locked")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "admin login temporarily locked"})
	case errors.Is(err, ErrTOTPChallengeInvalid):
		auditRequest(c, auditEventAdminLoginFailed, "admin", "login", "denied", "invalid_challenge")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired challenge"})
	case errors.Is(err, ErrTOTPInvalidCode):
		auditRequest(c, auditEventAdminLoginFailed, "admin", "login", "denied", "bad_totp")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid totp code"})
	case errors.Is(err, ErrTOTPCorrupt):
		auditRequest(c, auditEventAdminLoginFailed, "admin", "login", "denied", "totp_corrupt")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "two-factor authentication is misconfigured; check server logs"})
	case errors.Is(err, ErrTOTPNotConfigured):
		auditRequest(c, auditEventAdminLoginFailed, "admin", "login", "denied", "totp_not_enabled")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "totp is not enabled"})
	default:
		slog.Error("totp verification failed", "error", err)
		auditRequest(c, auditEventAdminLoginFailed, "admin", "login", "failed", "internal_error")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to verify two-factor authentication"})
	}
}

// setAuthRetryAfter 给认证类 429 补 Retry-After：取 IP 失败锁与账户级退避的剩余秒数。
func (s *Server) setAuthRetryAfter(c *gin.Context) {
	if seconds := s.adminAuth.LockRetryAfter(c.ClientIP()); seconds > 0 {
		c.Header("Retry-After", strconv.Itoa(seconds))
	}
}

// issueAdminSession 下发会话 Cookie，并返回 token 供调用方写审计指纹
// （gin 的 SetCookie 只写响应头，审计读不到刚下发的 Cookie）。
func (s *Server) issueAdminSession(c *gin.Context) string {
	token, err := s.adminAuth.GenerateToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create session"})
		return ""
	}
	s.setAdminCookie(c, token, int(adminSessionTTL.Seconds()))
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
	return token
}

// @Summary 查询两步验证状态
// @Description 只返回是否启用与剩余恢复码数量，永不返回密钥。
// @Tags admin
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/admin/totp [get]
// handleAPIGetTOTPStatus 返回两步验证状态（永不返回密钥）。
func (s *Server) handleAPIGetTOTPStatus(c *gin.Context) {
	cfg := s.stateStore.TOTPConfig()
	session, _ := c.Cookie("go_remote_token")
	c.JSON(http.StatusOK, gin.H{
		"enabled":             cfg.Enabled(),
		"setup_pending":       s.adminAuth.PendingTOTPSetup(session),
		"recovery_codes_left": len(cfg.RecoveryHashes),
	})
}

// @Summary 生成两步验证密钥
// @Description 生成待激活密钥与二维码，要求重新输入当前密码。请求体字段：password。
// @Tags admin
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/admin/totp/setup [post]
// handleAPITOTPSetup 生成待激活密钥与二维码；要求重新输入当前密码。
func (s *Server) handleAPITOTPSetup(c *gin.Context) {
	var req struct {
		Password string `json:"password"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}
	if req.Password == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password is required"})
		return
	}
	if err := s.adminAuth.CheckPassword(c.ClientIP(), req.Password); err != nil {
		reason := "bad_password"
		if errors.Is(err, ErrAdminLoginLocked) {
			reason = "locked"
			s.setAuthRetryAfter(c)
			auditRequest(c, auditEventAdminTOTPSetup, "admin", "start_totp_setup", "failed", reason)
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "admin login temporarily locked"})
			return
		}
		auditRequest(c, auditEventAdminTOTPSetup, "admin", "start_totp_setup", "failed", reason)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid password"})
		return
	}

	session, _ := c.Cookie("go_remote_token")
	secret, uri, qrDataURL, err := s.adminAuth.StartTOTPSetup(session)
	switch {
	case err == nil:
		auditRequest(c, auditEventAdminTOTPSetup, "admin", "start_totp_setup", "ok", "")
	case errors.Is(err, ErrTOTPAlreadyEnabled):
		auditRequest(c, auditEventAdminTOTPSetup, "admin", "start_totp_setup", "failed", "already_enabled")
		c.JSON(http.StatusConflict, gin.H{"error": "totp is already enabled"})
		return
	case errors.Is(err, ErrStateEncryptionKeyRequired):
		auditRequest(c, auditEventAdminTOTPSetup, "admin", "start_totp_setup", "denied", "state_encryption_required")
		c.JSON(http.StatusConflict, gin.H{"error": "state encryption is required to enable TOTP; set GOREMOTE_STATE_KEY or --state-key first"})
		return
	default:
		slog.Error("failed to start totp setup", "error", err)
		auditRequest(c, auditEventAdminTOTPSetup, "admin", "start_totp_setup", "failed", "invalid_state")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to start totp setup"})
		return
	}
	slog.Info("admin totp setup started", "ip", c.ClientIP())
	c.JSON(http.StatusOK, gin.H{
		"secret":      secret,
		"otpauth_uri": uri,
		"qr_data_url": qrDataURL,
		"expires_in":  int(totpSetupTTL / time.Second),
	})
}

// @Summary 启用两步验证
// @Description 用动态码确认待激活密钥；恢复码只返回一次。请求体字段：code。
// @Tags admin
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 409 {object} map[string]interface{}
// @Failure 429 {object} map[string]interface{}
// @Router /api/admin/totp/enable [post]
// handleAPITOTPEnable 用动态码确认待激活密钥，恢复码只在这次响应里出现一次。
func (s *Server) handleAPITOTPEnable(c *gin.Context) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}
	if strings.TrimSpace(req.Code) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "code is required"})
		return
	}

	session, _ := c.Cookie("go_remote_token")
	codes, err := s.adminAuth.EnableTOTP(session, req.Code, c.ClientIP())
	switch {
	case err == nil:
		auditRequest(c, auditEventAdminTOTPEnable, "admin", "enable_totp", "ok", "",
			slog.Int("recovery_codes", len(codes)))
		c.JSON(http.StatusOK, gin.H{"status": "ok", "recovery_codes": codes})
	case errors.Is(err, ErrAdminLoginLocked):
		s.setAuthRetryAfter(c)
		auditRequest(c, auditEventAdminTOTPEnable, "admin", "enable_totp", "failed", "locked")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "admin login temporarily locked"})
	case errors.Is(err, ErrTOTPInvalidCode):
		auditRequest(c, auditEventAdminTOTPEnable, "admin", "enable_totp", "failed", "invalid_code")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid totp code"})
	case errors.Is(err, ErrTOTPSetupExpired):
		auditRequest(c, auditEventAdminTOTPEnable, "admin", "enable_totp", "failed", "setup_expired")
		c.JSON(http.StatusConflict, gin.H{"error": "totp setup is not pending or has expired"})
	case errors.Is(err, ErrTOTPAlreadyEnabled):
		auditRequest(c, auditEventAdminTOTPEnable, "admin", "enable_totp", "failed", "already_enabled")
		c.JSON(http.StatusConflict, gin.H{"error": "totp is already enabled"})
	case errors.Is(err, ErrStateEncryptionKeyRequired):
		auditRequest(c, auditEventAdminTOTPEnable, "admin", "enable_totp", "denied", "state_encryption_required")
		c.JSON(http.StatusConflict, gin.H{"error": "state encryption is required to enable TOTP; set GOREMOTE_STATE_KEY or --state-key first"})
	default:
		slog.Error("failed to enable totp", "error", err)
		auditRequest(c, auditEventAdminTOTPEnable, "admin", "enable_totp", "failed", "invalid_state")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to enable two-factor authentication"})
	}
}

// @Summary 用恢复码关闭两步验证
// @Description 手机丢失时的自助出口：密码 + 一枚未使用过的恢复码。请求体字段：password、recovery_code。
// @Tags admin
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/admin/totp/recover [post]
// handleAPITOTPRecover 用恢复码关闭两步验证（手机丢失时的自助出口）。
func (s *Server) handleAPITOTPRecover(c *gin.Context) {
	var req struct {
		Password     string `json:"password"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}
	if req.Password == "" || strings.TrimSpace(req.RecoveryCode) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password and recovery_code are required"})
		return
	}

	session, _ := c.Cookie("go_remote_token")
	err := s.adminAuth.RecoverTOTP(c.ClientIP(), session, req.Password, req.RecoveryCode)
	switch {
	case err == nil:
		auditRequest(c, auditEventAdminTOTPRecover, "admin", "recover_totp", "ok", "")
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	case errors.Is(err, ErrAdminLoginLocked):
		s.setAuthRetryAfter(c)
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "admin login temporarily locked"})
	case errors.Is(err, ErrAdminInvalidPassword):
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid password"})
	case errors.Is(err, ErrTOTPInvalidCode):
		auditRequest(c, auditEventAdminTOTPRecover, "admin", "recover_totp", "failed", "invalid_code")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid recovery code"})
	case errors.Is(err, ErrTOTPNotConfigured):
		auditRequest(c, auditEventAdminTOTPRecover, "admin", "recover_totp", "failed", "not_configured")
		c.JSON(http.StatusConflict, gin.H{"error": "totp is not enabled"})
	default:
		slog.Error("failed to recover totp", "error", err)
		auditRequest(c, auditEventAdminTOTPRecover, "admin", "recover_totp", "failed", "invalid_state")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to disable two-factor authentication"})
	}
}

// @Summary 关闭两步验证
// @Description 必须同时提供密码与当前动态码。请求体字段：password、code。
// @Tags admin
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/admin/totp/disable [post]
// handleAPITOTPDisable 关闭两步验证，必须同时提供密码与当前动态码。
func (s *Server) handleAPITOTPDisable(c *gin.Context) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}
	if req.Password == "" || strings.TrimSpace(req.Code) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password and code are required"})
		return
	}

	session, _ := c.Cookie("go_remote_token")
	err := s.adminAuth.DisableTOTP(c.ClientIP(), session, req.Password, req.Code)
	switch {
	case err == nil:
		auditRequest(c, auditEventAdminTOTPDisable, "admin", "disable_totp", "ok", "")
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	case errors.Is(err, ErrAdminLoginLocked):
		s.setAuthRetryAfter(c)
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "admin login temporarily locked"})
	case errors.Is(err, ErrAdminInvalidPassword):
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid password"})
	case errors.Is(err, ErrTOTPInvalidCode):
		auditRequest(c, auditEventAdminTOTPDisable, "admin", "disable_totp", "failed", "invalid_code")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid totp code"})
	case errors.Is(err, ErrTOTPCorrupt):
		c.JSON(http.StatusInternalServerError, gin.H{"error": "two-factor authentication is misconfigured; check server logs"})
	case errors.Is(err, ErrTOTPNotConfigured):
		auditRequest(c, auditEventAdminTOTPDisable, "admin", "disable_totp", "failed", "not_configured")
		c.JSON(http.StatusConflict, gin.H{"error": "totp is not enabled"})
	default:
		slog.Error("failed to disable totp", "error", err)
		auditRequest(c, auditEventAdminTOTPDisable, "admin", "disable_totp", "failed", "invalid_state")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to disable two-factor authentication"})
	}
}

// @Summary 修改管理密码
// @Description 需要当前密码；已启用两步验证时必须同时提供当前动态码。请求体字段：current_password、new_password、totp_code。
// @Tags admin
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 429 {object} map[string]interface{}
// @Router /api/admin/password [put]
func (s *Server) handleAPIChangeAdminPassword(c *gin.Context) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		TOTPCode        string `json:"totp_code"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}

	if err := s.adminAuth.ChangePassword(c.ClientIP(), req.CurrentPassword, req.NewPassword, req.TOTPCode); err != nil {
		reason := "internal_error"
		status := http.StatusInternalServerError
		message := "failed to change password"
		switch {
		case errors.Is(err, ErrAdminInvalidPassword):
			reason = "bad_password"
			status = http.StatusUnauthorized
			message = "current password is invalid"
		case errors.Is(err, ErrAdminLoginLocked):
			reason = "locked"
			status = http.StatusTooManyRequests
			message = "admin login temporarily locked"
			s.setAuthRetryAfter(c)
		case errors.Is(err, ErrAdminWeakPassword):
			reason = "weak_password"
			status = http.StatusBadRequest
			message = "new password must be 12-72 bytes and use at least 3 character types"
		case errors.Is(err, ErrTOTPInvalidCode):
			reason = "invalid_totp"
			status = http.StatusUnauthorized
			message = "a valid current totp code is required when two-factor authentication is enabled"
		case errors.Is(err, ErrTOTPCorrupt):
			reason = "totp_corrupt"
			message = "two-factor authentication is misconfigured; check server logs"
		}
		c.JSON(status, gin.H{"error": message})
		auditRequest(c, auditEventAdminPasswordChange, "admin", "change_password", "failed", reason)
		return
	}

	s.setAdminCookie(c, "", -1)
	s.setupMgr.EndWizard()
	auditRequest(c, auditEventAdminPasswordChange, "admin", "change_password", "ok", "")
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// @Summary 退出登录
// @Description 清空会话 Cookie。
// @Tags auth
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/logout [post]
func (s *Server) handleLogout(c *gin.Context) {
	token, _ := c.Cookie("go_remote_token")
	if token != "" && s.adminAuth.Validate(token) {
		s.adminAuth.Logout(token)
		s.setupMgr.EndWizard()
	}
	s.setAdminCookie(c, "", -1)
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (s *Server) setAdminCookie(c *gin.Context, token string, maxAge int) {
	c.SetSameSite(http.SameSiteStrictMode)
	secure := s.tlsEnabled || c.Request.TLS != nil || s.publicOriginIsHTTPS()
	c.SetCookie("go_remote_token", token, maxAge, "/", "", secure, true)
}

// @Summary 检查会话
// @Description 返回当前请求是否携带有效管理员会话。
// @Tags auth
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Router /api/check-auth [get]
func (s *Server) handleCheckAuth(c *gin.Context) {
	token, _ := c.Cookie("go_remote_token")
	if s.adminAuth.Validate(token) {
		c.JSON(http.StatusOK, gin.H{"authenticated": true})
		return
	}
	c.JSON(http.StatusOK, gin.H{"authenticated": false})
}

func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		token, _ := c.Cookie("go_remote_token")
		if s.adminAuth.Validate(token) {
			c.Next()
			return
		}

		path := c.Request.URL.Path
		if path == "/login.html" {
			c.Next()
			return
		}

		if strings.Contains(c.GetHeader("Accept"), "application/json") || strings.HasPrefix(path, "/api") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Redirect(http.StatusFound, "/login.html")
		c.Abort()
	}
}

type TunnelRequest struct {
	ClientID  string `json:"client_id"`
	LocalAddr string `json:"local_addr"`
	LocalPort int    `json:"local_port"`
	Protocol  string `json:"protocol"`
	Exposure  string `json:"exposure"`
}

// TunnelListResponse 是隧道列表接口的响应体。写成具名类型是为了让 swagger 把
// TunnelView 展开成真实字段（含 rx_bytes/rx_rate），而不是一个空对象；JSON 形状
// 与原来的 gin.H 完全一致。
type TunnelListResponse struct {
	Tunnels []TunnelView `json:"tunnels"`
	Total   int          `json:"total"`
}

type settingsUpdateRequest struct {
	PortRangeStart      *int     `json:"port_range_start"`
	PortRangeEnd        *int     `json:"port_range_end"`
	MaxTunnelsPerClient *int     `json:"max_tunnels_per_client"`
	DefaultLocalAddr    *string  `json:"default_local_addr"`
	PublicHost          *string  `json:"public_host"`
	MaxConnPerMin       *int     `json:"max_conn_per_min"`
	ExternalConnPerMin  *int     `json:"external_conn_per_min"`
	LoginRateLimit      *int     `json:"login_rate_limit"`
	BlacklistThreshold  *int     `json:"blacklist_threshold"`
	MaxBodySizeMB       *int     `json:"max_body_size_mb"`
	HeartbeatInterval   *int     `json:"heartbeat_interval"`
	HeartbeatTimeout    *int     `json:"heartbeat_timeout"`
	GlobalWhitelist     []string `json:"global_whitelist"`
}

func normalizeTunnelTarget(localAddr string, localPort int, protocol string, defaultLocalAddr string) (string, string, error) {
	localAddr = strings.TrimSpace(localAddr)
	if localAddr == "" {
		localAddr = strings.TrimSpace(defaultLocalAddr)
	}
	if localAddr == "" {
		return "", "", fmt.Errorf("local_addr is required")
	}
	if len(localAddr) > 255 {
		return "", "", fmt.Errorf("local_addr is too long")
	}
	if strings.ContainsAny(localAddr, "\x00\r\n\t ") {
		return "", "", fmt.Errorf("local_addr contains invalid whitespace or control characters")
	}
	if host, port, err := net.SplitHostPort(localAddr); err == nil && host != "" && port != "" {
		return "", "", fmt.Errorf("local_addr must not include a port")
	}
	if strings.Contains(localAddr, ":") {
		if net.ParseIP(localAddr) == nil {
			return "", "", fmt.Errorf("local_addr must be a valid IP literal when it contains ':'")
		}
	} else if strings.ContainsAny(localAddr, "/?#@[]\\") {
		return "", "", fmt.Errorf("local_addr contains invalid characters")
	}

	if localPort < 1 || localPort > 65535 {
		return "", "", fmt.Errorf("local_port must be in range 1-65535")
	}

	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if protocol == "" {
		protocol = "tcp"
	}
	if protocol != "tcp" {
		return "", "", fmt.Errorf("unsupported protocol %q: only tcp is supported", protocol)
	}

	return localAddr, protocol, nil
}

func decodeStrictJSON(c *gin.Context, dst interface{}) bool {
	contentType := c.GetHeader("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || (mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json")) {
		c.JSON(http.StatusUnsupportedMediaType, gin.H{"error": "Content-Type must be application/json"})
		return false
	}

	data, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return false
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON: empty or null body"})
		return false
	}
	if err := common.ValidateJSONNoDuplicateKeys(trimmed); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON: duplicate or malformed keys"})
		return false
	}

	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON"})
		return false
	}

	var extra struct{}
	if err := decoder.Decode(&extra); err != io.EOF {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return false
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON: multiple JSON values"})
		return false
	}

	return true
}

// @Summary 列出在线客户端
// @Description 只包含当前 WebSocket 连接在线的 agent。
// @Tags clients
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/clients [get]
func (s *Server) handleAPIClients(c *gin.Context) {
	clients := s.clients.Snapshot()
	c.JSON(http.StatusOK, gin.H{
		"clients": clients,
		"total":   len(clients),
	})
}

// @Summary 客户端详情
// @Description 按客户端 ID 查询在线 agent。
// @Tags clients
// @Produce json
// @Param id path string true "客户端 ID"
// @Success 200 {object} server.ClientInfo
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Router /api/clients/{id} [get]
func (s *Server) handleAPIClientDetail(c *gin.Context) {
	client, ok := s.clients.SnapshotByID(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "client not found"})
		return
	}
	c.JSON(http.StatusOK, client)
}

// @Summary 列出指定客户端的隧道
// @Description 返回该设备名下的全部隧道定义及其运行时速率。
// @Tags tunnel
// @Produce json
// @Param client_id path string true "客户端 ID"
// @Success 200 {object} server.TunnelListResponse
// @Failure 401 {object} map[string]interface{}
// @Router /api/client-tunnels/{client_id} [get]
func (s *Server) handleAPIListClientTunnels(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}

	clientID := c.Param("client_id")
	tunnels := s.tunnelManager.ListTunnelsByClient(clientID)
	views := make([]TunnelView, len(tunnels))
	for i := range tunnels {
		views[i] = newTunnelView(tunnels[i])
	}
	c.JSON(http.StatusOK, TunnelListResponse{Tunnels: views, Total: len(views)})
}

func (s *Server) requireTunnel(c *gin.Context) bool {
	if s.tunnelManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "tunnel is not enabled"})
		return false
	}
	return true
}

// @Summary 创建隧道
// @Description 为指定在线设备创建端口映射。local_addr/local_port 是设备侧目标，exposure 决定监听 0.0.0.0 还是 127.0.0.1。
// @Tags tunnel
// @Produce json
// @Param request body server.TunnelRequest true "隧道创建请求"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Failure 503 {object} map[string]interface{}
// @Router /api/tunnels [post]
func (s *Server) handleAPICreateTunnel(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}

	var req TunnelRequest
	if !decodeStrictJSON(c, &req) {
		return
	}

	if req.ClientID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "client_id is required"})
		return
	}

	settings := s.stateStore.GetSettings()
	localAddr, protocol, err := normalizeTunnelTarget(req.LocalAddr, req.LocalPort, req.Protocol, settings.DefaultLocalAddr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.LocalAddr = localAddr
	req.Protocol = protocol

	client, ok := s.clients.Get(req.ClientID)
	if !ok {
		auditRequest(c, auditEventTunnelCreate, "tunnel:-", "create", "denied", "device_offline",
			slog.String("client_id", req.ClientID))
		c.JSON(http.StatusNotFound, gin.H{"error": "client not found or offline"})
		return
	}

	exposure, _, err := normalizeTunnelExposure(req.Exposure)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 先选一个空闲端口并占位。listener 立刻关掉：真正的 bind 在定义落盘
	// 之后由 applyTunnel 做（定义是真相，绑定是投影）。
	publicPort, ln, err := s.tunnelManager.AllocatePortForExposure(exposure)
	if err != nil {
		auditRequest(c, auditEventTunnelCreate, "tunnel:-", "create", "failed", "no_available_port",
			slog.String("client_id", req.ClientID), slog.String("exposure", exposure))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "no available ports"})
		return
	}
	ln.Close()

	tunnelID := generateUUID()
	if err := s.tunnelManager.CreateTunnel(
		tunnelID,
		req.ClientID,
		client,
		req.Protocol,
		req.LocalAddr,
		req.LocalPort,
		publicPort,
		exposure,
	); err != nil {
		s.tunnelManager.ReleasePort(publicPort)
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 定义已经落盘：apply 失败只把 status 标成 port_conflict/apply_failed，
	// 不再回滚定义、也不把 HTTP 码改成 5xx。
	tunnel, err := s.tunnelManager.ApplyTunnel(tunnelID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	response := gin.H{
		"tunnel_id":   tunnelID,
		"public_port": publicPort,
		"access_addr": tunnelAccessAddr(s.advertisedTunnelHost(c.Request.Host), publicPort, exposure),
		"exposure":    exposure,
		"local_addr":  req.LocalAddr,
		"local_port":  req.LocalPort,
		"protocol":    req.Protocol,
		"status":      tunnel.Status,
	}
	if tunnel.LastError != "" {
		response["last_error"] = tunnel.LastError
	}
	auditRequest(c, auditEventTunnelCreate, "tunnel:"+tunnelID, "create", "ok", "",
		slog.String("client_id", req.ClientID),
		slog.Int("public_port", publicPort),
		slog.String("exposure", exposure),
		slog.String("protocol", req.Protocol),
		slog.String("local", net.JoinHostPort(req.LocalAddr, strconv.Itoa(req.LocalPort))))
	c.JSON(http.StatusOK, response)
}

func (s *Server) advertisedTunnelHost(reqHost string) string {
	settings := s.stateStore.GetSettings()
	if settings.PublicHost != "" {
		return settings.PublicHost
	}

	if host, _, err := net.SplitHostPort(reqHost); err == nil && host != "" {
		return host
	}

	if reqHost != "" {
		return reqHost
	}

	if s.config.Server.Host != "" && s.config.Server.Host != "0.0.0.0" && s.config.Server.Host != "::" {
		return s.config.Server.Host
	}

	return "127.0.0.1"
}

func tunnelPublicAddr(host string, port int) string {
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

func tunnelAccessAddr(host string, port int, exposure string) string {
	if exposure == TunnelExposureServerLocal {
		return tunnelPublicAddr(TunnelBindServerLocal, port)
	}
	return tunnelPublicAddr(host, port)
}

// parsePagination 解析可选的 limit/offset：未传 limit 时保持旧行为返回全部
// （limit=0），传入时限制 1-1000，避免大响应；offset >= 0。
func parsePagination(c *gin.Context) (limit, offset int, ok bool) {
	if raw := strings.TrimSpace(c.Query("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 1000 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "limit must be in range 1-1000"})
			return 0, 0, false
		}
		limit = v
	}
	if raw := strings.TrimSpace(c.Query("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "offset must be >= 0"})
			return 0, 0, false
		}
		offset = v
	}
	return limit, offset, true
}

func slicePage[T any](items []T, limit, offset int) []T {
	if offset >= len(items) {
		return []T{}
	}
	items = items[offset:]
	if limit > 0 && limit < len(items) {
		items = items[:limit]
	}
	return items
}

// DeviceListSnapshot 是设备列表接口需要的最小投影，不复制 50 条断线历史切片。
type DeviceListSnapshot struct {
	ID                   string
	Name                 string
	Hostname             string
	OS                   string
	Status               string
	EncEnabled           bool
	IPWhitelist          []string
	FirstSeen            time.Time
	ApprovedAt           *time.Time
	LastSeen             *time.Time
	Disconnects24h       int
	LastDisconnectAt     *time.Time
	LastDisconnectReason string
	AgentVersion         string
}

// DeviceSnapshotsPage 在单次 RLock 内只构造指定页的设备投影，避免先深拷贝
// 全部设备再裁剪；返回未分页的总数。
func (s *StateStore) DeviceSnapshotsPage(now time.Time, offset, limit int) (int, []DeviceListSnapshot) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total := len(s.state.Devices)
	if offset >= total {
		return total, []DeviceListSnapshot{}
	}
	end := total
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	rows := make([]DeviceListSnapshot, 0, end-offset)
	for i := offset; i < end; i++ {
		d := &s.state.Devices[i]
		var whitelist []string
		if len(d.IPWhitelist) > 0 {
			whitelist = append([]string(nil), d.IPWhitelist...)
		}
		rows = append(rows, DeviceListSnapshot{
			ID:                   d.ID,
			Name:                 d.Name,
			Hostname:             d.Hostname,
			OS:                   d.OS,
			Status:               d.Status,
			EncEnabled:           d.EncEnabled,
			IPWhitelist:          whitelist,
			FirstSeen:            d.FirstSeen,
			ApprovedAt:           d.ApprovedAt,
			LastSeen:             d.LastSeen,
			Disconnects24h:       countDisconnectsWithin(d.DisconnectHistory, now, deviceDisconnectWindow),
			LastDisconnectAt:     d.LastDisconnectAt,
			LastDisconnectReason: d.LastDisconnectReason,
			AgentVersion:         d.AgentVersion,
		})
	}
	return total, rows
}

// @Summary 列出所有隧道
// @Description 返回隧道定义、状态与运行时速率（rx_bytes/tx_bytes 为累计值，rx_rate/tx_rate 为最近 1 秒字节数，单位 B/s）。可选 limit/offset 分页；total 始终为分页前总数。
// @Tags tunnel
// @Produce json
// @Param limit query int false "每页数量 1-1000（省略返回全部）"
// @Param offset query int false "偏移量（默认 0）"
// @Success 200 {object} server.TunnelListResponse
// @Failure 401 {object} map[string]interface{}
// @Router /api/tunnels [get]
func (s *Server) handleAPIListTunnels(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}
	limit, offset, ok := parsePagination(c)
	if !ok {
		return
	}

	tunnels := s.tunnelManager.ListTunnels()
	total := len(tunnels)
	page := slicePage(tunnels, limit, offset)
	views := make([]TunnelView, len(page))
	for i := range page {
		views[i] = newTunnelView(page[i])
	}
	c.JSON(http.StatusOK, TunnelListResponse{Tunnels: views, Total: total})
}

// @Summary 列出所有隧道速率
// @Description 2 秒轮询专用轻量接口：只返回 tunnel_id/status/last_error/rx_rate/tx_rate/last_disconnect_at。
// @Tags tunnel
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/tunnels/rates [get]
func (s *Server) handleAPIListTunnelRates(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}
	views := s.tunnelManager.ListTunnelRates()
	c.JSON(http.StatusOK, gin.H{
		"tunnels": views,
		"total":   len(views),
	})
}

// @Summary 获取隧道详情
// @Description 单条隧道的定义、状态与运行时速率。
// @Tags tunnel
// @Produce json
// @Param tunnel_id path string true "隧道 ID"
// @Success 200 {object} server.TunnelView
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Router /api/tunnels/{tunnel_id} [get]
func (s *Server) handleAPIGetTunnel(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}

	tunnelID := c.Param("tunnel_id")
	tunnel, ok := s.tunnelManager.GetTunnel(tunnelID)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "tunnel not found"})
		return
	}

	c.JSON(http.StatusOK, newTunnelView(tunnel))
}

// @Summary 获取隧道流量历史
// @Description 返回指定窗口内每个区间的平均速率（B/s，整数）。1h：30 秒一个点、120 个点；24h：10 分钟一个点、144 个点。数组时间升序，最后一个是当前区间（按已采样秒数折算，不是整段）。隧道存在但还没采过样（刚创建/刚重启）返回全 0 序列；历史是内存态，重启归零。
// @Tags tunnel
// @Produce json
// @Param tunnel_id path string true "隧道 ID"
// @Param window query string false "窗口：1h（默认）或 24h"
// @Success 200 {object} server.TunnelTrafficResponse
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Router /api/tunnels/{tunnel_id}/traffic [get]
func (s *Server) handleAPITunnelTraffic(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}

	// 先判隧道存在再判窗口：不存在的隧道无论窗口是否合法都是 404。
	tunnel, ok := s.tunnelManager.GetTunnel(c.Param("tunnel_id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "tunnel not found"})
		return
	}

	window := c.Query("window")
	if window == "" {
		window = trafficWindow1h
	}
	response, ok := tunnel.TunnelTraffic(window, time.Now())
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "window must be 1h or 24h"})
		return
	}
	c.JSON(http.StatusOK, response)
}

// @Summary 删除隧道
// @Description 删除定义并释放监听端口。
// @Tags tunnel
// @Produce json
// @Param tunnel_id path string true "隧道 ID"
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/tunnels/{tunnel_id} [delete]
func (s *Server) handleAPIDeleteTunnel(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}

	tunnelID := c.Param("tunnel_id")
	if _, err := s.tunnelManager.DeleteTunnel(tunnelID); err != nil {
		if errors.Is(err, errTunnelNotFound) {
			auditRequest(c, auditEventTunnelDelete, "tunnel:"+tunnelID, "delete", "failed", "tunnel_not_found")
			c.JSON(http.StatusNotFound, gin.H{"error": "tunnel not found"})
			return
		}
		auditRequest(c, auditEventTunnelDelete, "tunnel:"+tunnelID, "delete", "failed", "persist_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	auditRequest(c, auditEventTunnelDelete, "tunnel:"+tunnelID, "delete", "ok", "")
	c.JSON(http.StatusOK, gin.H{"success": true})
}

// @Summary 修改隧道
// @Description 更新目标地址、内网端口或入口类型；定义落盘后重新绑定。请求体字段：local_addr、local_port、public_port、protocol、exposure。
// @Tags tunnel
// @Produce json
// @Param tunnel_id path string true "隧道 ID"
// @Success 200 {object} server.Tunnel
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/tunnels/{tunnel_id} [put]
func (s *Server) handleAPIUpdateTunnel(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}

	tunnelID := c.Param("tunnel_id")

	var req struct {
		LocalAddr  string `json:"local_addr"`
		LocalPort  int    `json:"local_port"`
		PublicPort int    `json:"public_port"`
		Protocol   string `json:"protocol"`
		Exposure   string `json:"exposure"`
	}

	if !decodeStrictJSON(c, &req) {
		return
	}
	if req.PublicPort != 0 && (req.PublicPort < 1 || req.PublicPort > 65535) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "public_port must be in range 1-65535 (omit or 0 to keep current port)"})
		return
	}

	settings := s.stateStore.GetSettings()
	localAddr, protocol, err := normalizeTunnelTarget(req.LocalAddr, req.LocalPort, req.Protocol, settings.DefaultLocalAddr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.LocalAddr = localAddr
	req.Protocol = protocol

	tunnel, err := s.tunnelManager.UpdateTunnel(tunnelID, req.LocalAddr, req.LocalPort, req.PublicPort, req.Protocol, req.Exposure)
	if err != nil {
		switch {
		case errors.Is(err, errTunnelNotFound):
			auditRequest(c, auditEventTunnelUpdate, "tunnel:"+tunnelID, "update", "failed", "tunnel_not_found")
			c.JSON(http.StatusNotFound, gin.H{"error": "tunnel not found"})
		case errors.Is(err, errTunnelPersist):
			auditRequest(c, auditEventTunnelUpdate, "tunnel:"+tunnelID, "update", "failed", "persist_failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		default:
			auditRequest(c, auditEventTunnelUpdate, "tunnel:"+tunnelID, "update", "failed", "invalid_request")
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		}
		return
	}

	auditRequest(c, auditEventTunnelUpdate, "tunnel:"+tunnelID, "update", "ok", "",
		slog.String("local", net.JoinHostPort(req.LocalAddr, strconv.Itoa(req.LocalPort))),
		slog.Int("public_port", tunnel.PublicPort),
		slog.String("exposure", tunnel.Exposure))
	c.JSON(http.StatusOK, tunnel)
}

// @Summary 重试隧道绑定
// @Description 手动重试一次端口绑定。已 active 时幂等返回；设备离线返回 409。
// @Tags tunnel
// @Produce json
// @Param tunnel_id path string true "隧道 ID"
// @Success 200 {object} server.Tunnel
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Failure 409 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/tunnels/{tunnel_id}/retry [post]
// handleAPIRetryTunnel 手动重试一次绑定：已 active 幂等返回，设备离线 409。
func (s *Server) handleAPIRetryTunnel(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}

	tunnel, err := s.tunnelManager.RetryTunnel(c.Param("tunnel_id"))
	if err != nil {
		switch {
		case errors.Is(err, errTunnelNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": "tunnel not found"})
		case errors.Is(err, errTunnelOffline):
			auditRequest(c, auditEventTunnelRetry, "tunnel:"+c.Param("tunnel_id"), "retry", "denied", "device_offline")
			c.JSON(http.StatusConflict, gin.H{"error": "device is offline", "code": "DEVICE_OFFLINE"})
		default:
			auditRequest(c, auditEventTunnelRetry, "tunnel:"+c.Param("tunnel_id"), "retry", "failed", "apply_failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	auditRequest(c, auditEventTunnelRetry, "tunnel:"+tunnel.TunnelID, "retry", "ok", "",
		slog.String("status", tunnel.Status))
	c.JSON(http.StatusOK, tunnel)
}

// @Summary 读取设备 IP 白名单
// @Description 空列表表示不限制来源 IP。
// @Tags security
// @Produce json
// @Param id path string true "设备 ID"
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Router /api/clients/{id}/whitelist [get]
func (s *Server) handleAPIGetWhitelist(c *gin.Context) {
	clientID := c.Param("id")
	device := s.stateStore.GetDeviceByID(clientID)
	if device == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"client_id":    clientID,
		"hostname":     device.Hostname,
		"ip_whitelist": device.IPWhitelist,
	})
}

// @Summary 更新设备 IP 白名单
// @Description 请求体字段：ips（IP 或 CIDR 列表，空列表表示不限制）。
// @Tags security
// @Produce json
// @Param id path string true "设备 ID"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Router /api/clients/{id}/whitelist [put]
func (s *Server) handleAPIUpdateWhitelist(c *gin.Context) {
	clientID := c.Param("id")
	device := s.stateStore.GetDeviceByID(clientID)
	if device == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
		return
	}

	var req struct {
		IPs *[]string `json:"ips"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}
	if req.IPs == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ips is required (use [] to clear the whitelist)"})
		return
	}
	if err := validateIPList(*req.IPs); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	deduped := deduplicateIPs(*req.IPs)
	if err := s.stateStore.UpdateDeviceSync(clientID, func(d *DeviceState) {
		d.IPWhitelist = deduped
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist the device whitelist"})
		return
	}
	auditRequest(c, auditEventWhitelistUpdate, "device:"+clientID, "update_whitelist", "ok", "",
		slog.Int("entries", len(deduped)))

	c.JSON(http.StatusOK, gin.H{
		"client_id":    clientID,
		"hostname":     device.Hostname,
		"ip_whitelist": deduped,
	})
}

// @Summary 读取全局 IP 白名单
// @Description 对全部设备生效的来源 IP 白名单。
// @Tags security
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/security/global-whitelist [get]
func (s *Server) handleAPIGetGlobalWhitelist(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"global_whitelist": s.GetGlobalWhitelist(),
	})
}

// @Summary 更新全局 IP 白名单
// @Description 请求体字段：ips（IP 或 CIDR 列表）。
// @Tags security
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/security/global-whitelist [put]
func (s *Server) handleAPIUpdateGlobalWhitelist(c *gin.Context) {
	var req struct {
		IPs *[]string `json:"ips"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}
	if req.IPs == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ips is required (use [] to clear the whitelist)"})
		return
	}
	if err := validateIPList(*req.IPs); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := s.SetGlobalWhitelist(*req.IPs); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist the global whitelist"})
		return
	}
	auditRequest(c, auditEventWhitelistUpdate, "global", "update_whitelist", "ok", "",
		slog.Int("entries", len(deduplicateIPs(*req.IPs))))

	c.JSON(http.StatusOK, gin.H{
		"global_whitelist": s.GetGlobalWhitelist(),
	})
}

// @Summary 读取黑名单
// @Description 含手动封禁与触发阈值的自动封禁（自动条目按 IPv6 /64 聚合），以及各来源的违规计数。
// @Tags security
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/security/blacklist [get]
func (s *Server) handleAPIGetBlacklist(c *gin.Context) {
	entries := s.blacklist.List()
	violations := s.blacklist.AllViolations()
	c.JSON(http.StatusOK, gin.H{
		"blacklist":  entries,
		"violations": violations,
		"threshold":  s.blacklist.GetThreshold(),
	})
}

// blacklistMaxDurationMinutes 是手动封禁时长（duration_minutes）的上限：一年。
// 0 表示永久。上限的意义是防溢出，见 handleAPIAddBlacklist。
const blacklistMaxDurationMinutes = 525600

// @Summary 手动封禁 IP
// @Description 请求体字段：ip、reason、duration_minutes（0 表示永久，最长 525600）。表满且全是手动条目时拒绝新增。
// @Tags security
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/security/blacklist [post]
func (s *Server) handleAPIAddBlacklist(c *gin.Context) {
	var req struct {
		IP       string `json:"ip"`
		Reason   string `json:"reason"`
		Duration int    `json:"duration_minutes"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}

	if req.IP == "" {
		auditRequest(c, auditEventBlacklistAdd, "blacklist:-", "add", "failed", "missing_ip")
		c.JSON(http.StatusBadRequest, gin.H{"error": "ip is required"})
		return
	}

	parsedIP := net.ParseIP(req.IP)
	if parsedIP == nil {
		auditRequest(c, auditEventBlacklistAdd, "blacklist:-", "add", "failed", "invalid_ip")
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid IP address"})
		return
	}
	req.IP = parsedIP.String()

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "manual"
	}
	if len(reason) > 256 || strings.ContainsAny(reason, "\r\n\t\x00") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "reason must be at most 256 bytes and contain no control characters"})
		return
	}

	// 必须校验范围：没有上限时 time.Duration(minutes)*time.Minute 会溢出成
	// 非正数，而 AddManual 只在 duration > 0 时设过期时间，结果一条「拉黑
	// 1 分钟」的请求会变成永久封禁。0 表示永久，最长一年。
	if req.Duration < 0 || req.Duration > blacklistMaxDurationMinutes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "duration_minutes must be in range 0-525600 (0 means permanent, at most one year)"})
		return
	}

	var duration time.Duration
	if req.Duration > 0 {
		duration = time.Duration(req.Duration) * time.Minute
	}

	if err := s.blacklist.AddManual(req.IP, reason, duration); err != nil {
		message := "failed to persist the blacklist entry; the IP was not blocked"
		if errors.Is(err, ErrBlacklistFull) {
			message = "blacklist is full and contains only manual entries; remove some entries before adding new ones"
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": message})
		return
	}

	auditRequest(c, auditEventBlacklistAdd, "blacklist:"+req.IP, "add", "ok", "",
		slog.String("source", blacklistSourceManual), slog.Int("duration_minutes", req.Duration))
	c.JSON(http.StatusOK, gin.H{
		"ip":      req.IP,
		"reason":  reason,
		"message": "IP added to blacklist",
	})
}

// @Summary 解除封禁
// @Description IP 可带 IPv6 /64 聚合键（形如 2001:db8::/64），路径里的斜杠按通配符保留。
// @Tags security
// @Produce json
// @Param ip path string true "IP 或 IPv6 /64 聚合键"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/security/blacklist/{ip} [delete]
func (s *Server) handleAPIRemoveBlacklist(c *gin.Context) {
	// 通配符参数带前导 "/"，先剥掉。自动拉黑的条目键是 IPv6 /64，
	// 里面本来就含 "/"，所以这里不能再按路径切分。
	ip := strings.TrimPrefix(c.Param("ip"), "/")
	if ip == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ip is required"})
		return
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String()
	}

	if err := s.blacklist.Remove(ip); err != nil {
		auditRequest(c, auditEventBlacklistRemove, "blacklist:"+ip, "remove", "failed", "persist_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist the blacklist removal; the IP is still blocked"})
		return
	}
	auditRequest(c, auditEventBlacklistRemove, "blacklist:"+ip, "remove", "ok", "")
	c.JSON(http.StatusOK, gin.H{"message": "IP removed from blacklist"})
}

// @Summary 读取自动封禁阈值
// @Description 同一来源在统计窗口内触发多少次探测即自动封禁；0 表示关闭自动封禁。
// @Tags security
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/security/blacklist-threshold [get]
func (s *Server) handleAPIGetBlacklistThreshold(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"threshold": s.blacklist.GetThreshold(),
	})
}

// @Summary 更新自动封禁阈值
// @Description 请求体字段：threshold（>= 0）。
// @Tags security
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/security/blacklist-threshold [put]
func (s *Server) handleAPIUpdateBlacklistThreshold(c *gin.Context) {
	var req struct {
		Threshold int `json:"threshold"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}

	if req.Threshold < 0 || req.Threshold > 1000000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "threshold must be in range 0-1000000"})
		return
	}

	if err := s.UpdateSettings(func(st *ServerSettings) {
		st.BlacklistThreshold = req.Threshold
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist the blacklist threshold"})
		return
	}
	s.blacklist.SetThreshold(req.Threshold)
	auditRequest(c, auditEventBlacklistThreshold, "blacklist", "update_threshold", "ok", "",
		slog.Int("threshold", req.Threshold))

	c.JSON(http.StatusOK, gin.H{
		"threshold": s.blacklist.GetThreshold(),
	})
}

// @Summary 查询端口占用
// @Description 返回端口范围内的占用情况，供面板提示。
// @Tags tunnel
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/port-status [get]
func (s *Server) handleAPIPortStatus(c *gin.Context) {
	if !s.requireTunnel(c) {
		return
	}

	status := s.tunnelManager.GetPortStatus()
	c.JSON(http.StatusOK, status)
}

// @Summary 列出设备
// @Description 列出设备（含待审批，status 字段区分 pending/authorized），附在线状态、加密开关与断线留痕字段。可选 limit/offset 分页；total 始终为分页前总数。
// @Tags device
// @Produce json
// @Param limit query int false "每页数量 1-1000（省略返回全部）"
// @Param offset query int false "偏移量（默认 0）"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/devices [get]
func (s *Server) handleAPIListDevices(c *gin.Context) {
	limit, offset, ok := parsePagination(c)
	if !ok {
		return
	}
	now := time.Now()
	total, snapshots := s.stateStore.DeviceSnapshotsPage(now, offset, limit)
	// 断线留痕字段名是与前端定死的契约：last_seen / disconnects_24h /
	// last_disconnect_at / last_disconnect_reason。disconnects_24h 每次现算，
	// 不落盘，避免计数与历史记录对不上。
	type deviceInfo struct {
		ID                   string     `json:"id"`
		Name                 string     `json:"name"`
		Hostname             string     `json:"hostname"`
		OS                   string     `json:"os"`
		Status               string     `json:"status"`
		EncEnabled           bool       `json:"enc_enabled"`
		IPWhitelist          []string   `json:"ip_whitelist"`
		FirstSeen            time.Time  `json:"first_seen"`
		ApprovedAt           *time.Time `json:"approved_at,omitempty"`
		Online               bool       `json:"online"`
		LastSeen             string     `json:"last_seen,omitempty"`
		Disconnects24h       int        `json:"disconnects_24h"`
		LastDisconnectAt     string     `json:"last_disconnect_at,omitempty"`
		LastDisconnectReason string     `json:"last_disconnect_reason,omitempty"`
		// agent_version 来自握手参数，老 agent 为空；agent_outdated 每次请求
		// 现算——服务端升级后立刻翻转，不用等 agent 重连。
		AgentVersion  string `json:"agent_version"`
		AgentOutdated bool   `json:"agent_outdated"`
	}

	serverVersion := buildinfo.String()
	online := s.clients.OnlineSet()
	result := make([]deviceInfo, 0, len(snapshots))
	for _, d := range snapshots {
		_, isOnline := online[d.ID]
		lastSeen := ""
		if d.LastSeen != nil {
			lastSeen = d.LastSeen.Format(time.RFC3339)
		}
		lastDisconnectAt := ""
		if d.LastDisconnectAt != nil {
			lastDisconnectAt = d.LastDisconnectAt.Format(time.RFC3339)
		}
		result = append(result, deviceInfo{
			ID:                   d.ID,
			Name:                 d.Name,
			Hostname:             d.Hostname,
			OS:                   d.OS,
			Status:               d.Status,
			EncEnabled:           d.EncEnabled,
			IPWhitelist:          d.IPWhitelist,
			FirstSeen:            d.FirstSeen,
			ApprovedAt:           d.ApprovedAt,
			Online:               isOnline,
			LastSeen:             lastSeen,
			Disconnects24h:       d.Disconnects24h,
			LastDisconnectAt:     lastDisconnectAt,
			LastDisconnectReason: d.LastDisconnectReason,
			AgentVersion:         d.AgentVersion,
			AgentOutdated:        agentVersionOutdated(d.AgentVersion, serverVersion),
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"devices": result,
		"total":   total,
	})
}

// @Summary 列出待审批设备
// @Description 等待管理员审批的设备，超过 24 小时自动过期。可选 limit/offset 分页；total 始终为分页前总数。
// @Tags device
// @Produce json
// @Param limit query int false "每页数量 1-1000（省略返回全部）"
// @Param offset query int false "偏移量（默认 0）"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/devices/pending [get]
// countDisconnectsWithin 数窗口内的断线次数。
//
// 排除 server_shutdown：发版重启是我们自己干的，不是故障；把它算进「24 小时
// 断连次数」会让这个指标每次发版都涨，再也没法用来判断链路稳不稳。历史记录
// 仍然保留 server_shutdown（面板的「上次断开原因」就靠它区分发版与故障）。
//
// 历史只保留最近 deviceDisconnectHistoryLimit 条，所以极端情况下这个数会封顶
// 在该上限——对判断「是不是在反复掉线」足够，也把状态文件钉在小尺寸。
func countDisconnectsWithin(history []DeviceDisconnect, now time.Time, window time.Duration) int {
	count := 0
	for _, record := range history {
		if record.Reason == disconnectReasonServerShutdown {
			continue
		}
		if now.Sub(record.At) <= window {
			count++
		}
	}
	return count
}

func (s *Server) handleAPIListPendingDevices(c *gin.Context) {
	limit, offset, ok := parsePagination(c)
	if !ok {
		return
	}
	pending := s.stateStore.GetDevicesByStatus("pending")
	pendingTotal := len(pending)
	pending = slicePage(pending, limit, offset)
	type pendingInfo struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		Hostname  string    `json:"hostname"`
		OS        string    `json:"os"`
		FirstSeen time.Time `json:"first_seen"`
		RemoteIP  string    `json:"remote_ip"`
	}

	result := make([]pendingInfo, 0, len(pending))
	for _, d := range pending {
		remoteIP := ""
		if conn, ok := s.deviceMgr.GetPendingConn(d.ID); ok {
			remoteIP = conn.RemoteIP
		}
		result = append(result, pendingInfo{
			ID:        d.ID,
			Name:      d.Name,
			Hostname:  d.Hostname,
			OS:        d.OS,
			FirstSeen: d.FirstSeen,
			RemoteIP:  remoteIP,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"devices": result,
		"total":   pendingTotal,
	})
}

// @Summary 审批设备
// @Description 把待审批设备转为已审批并下发设备密钥。
// @Tags device
// @Produce json
// @Param id path string true "待审批设备 ID"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/devices/pending/{id}/approve [post]
func (s *Server) handleAPIApproveDevice(c *gin.Context) {
	deviceID := c.Param("id")

	device, encKeyEncrypted, serverDHPubkey, err := s.deviceMgr.ApproveDevice(deviceID)
	if err != nil {
		switch {
		case errors.Is(err, errDeviceNotFound):
			auditRequest(c, auditEventDeviceApprove, "device:"+deviceID, "approve", "failed", "device_not_found")
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, errDeviceNotPending):
			auditRequest(c, auditEventDeviceApprove, "device:"+deviceID, "approve", "failed", "not_pending")
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case errors.Is(err, errDevicePersist):
			auditRequest(c, auditEventDeviceApprove, "device:"+deviceID, "approve", "failed", "persist_failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist device approval"})
		default:
			auditRequest(c, auditEventDeviceApprove, "device:"+deviceID, "approve", "failed", "invalid_state")
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		}
		return
	}

	warning := ""
	if conn, ok := s.deviceMgr.GetPendingConn(deviceID); ok {
		okPayload := common.RegisterOKPayload{
			ClientID:        device.ID,
			EncKeyEncrypted: encKeyEncrypted,
			ServerDHPubkey:  serverDHPubkey,
			EncEnabled:      s.deviceEncryptionActive(device),
		}
		if err := s.handler.signRegisterOKPayload(&okPayload, conn.Client); err != nil {
			slog.Error("failed to sign register_ok for approved device", "device_id", deviceID, "error", err)
			auditRequest(c, auditEventDeviceApprove, "device:"+deviceID, "approve", "failed", "sign_failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "device approved but register_ok could not be prepared"})
			return
		}
		if conn.Client != nil {
			s.applyClientEncryption(conn.Client, device.ID, okPayload.EncEnabled)
			if err := s.sendRegisterOK(conn.Client, okPayload); err != nil {
				// 状态已经同步落盘；连接已由 sendRegisterOK 关闭，agent 重连后
				// 会通过 reauth 再次收到 register_ok。
				slog.Warn("failed to send register_ok after approval", "device_id", deviceID, "error", err)
				warning = "device approved, but register_ok delivery failed; the device will reconnect automatically"
			}
		}
	}

	auditRequest(c, auditEventDeviceApprove, "device:"+deviceID, "approve", "ok", "",
		slog.String("hostname", device.Hostname), slog.String("os", device.OS))
	resp := gin.H{
		"device_id": deviceID,
		"status":    "approved",
	}
	if warning != "" {
		resp["warning"] = warning
	}
	c.JSON(http.StatusOK, resp)
}

// @Summary 拒绝设备
// @Description 移除待审批设备并关闭其连接。
// @Tags device
// @Produce json
// @Param id path string true "待审批设备 ID"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/devices/pending/{id}/deny [post]
func (s *Server) handleAPIDenyDevice(c *gin.Context) {
	deviceID := c.Param("id")
	info, err := s.deviceMgr.DenyDeviceDetach(deviceID)
	if err != nil {
		switch {
		case errors.Is(err, errDeviceNotFound):
			auditRequest(c, auditEventDeviceDeny, "device:"+deviceID, "deny", "failed", "device_not_found")
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, errDeviceNotPending):
			auditRequest(c, auditEventDeviceDeny, "device:"+deviceID, "deny", "failed", "not_pending")
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case errors.Is(err, errDevicePersist):
			auditRequest(c, auditEventDeviceDeny, "device:"+deviceID, "deny", "failed", "persist_failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist device denial"})
		default:
			auditRequest(c, auditEventDeviceDeny, "device:"+deviceID, "deny", "failed", "invalid_state")
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	// 落盘成功后才通知并按连接状态发送失败：设备已从 pending 移除，不再存在
	// 「已关闭连接却发现设备仍 pending/已授权」的竞态。
	if info != nil && info.Client != nil {
		failPayload := common.RegisterFailPayload{Reason: "registration denied by admin"}
		payloadJSON, _ := json.Marshal(failPayload)
		_ = info.Client.WriteJSON(common.Message{Type: "register_fail", Payload: payloadJSON})
		closeClientConn(info.Client)
	}

	auditRequest(c, auditEventDeviceDeny, "device:"+deviceID, "deny", "ok", "")
	c.JSON(http.StatusOK, gin.H{
		"device_id": deviceID,
		"status":    "denied",
	})
}

// @Summary 删除设备
// @Description 连带删除该设备的隧道定义；设备需要重新审批才能接入。
// @Tags device
// @Produce json
// @Param id path string true "设备 ID"
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 404 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/devices/{id} [delete]
func (s *Server) handleAPIDeleteDevice(c *gin.Context) {
	deviceID := c.Param("id")

	if s.stateStore.GetDeviceByID(deviceID) == nil {
		auditRequest(c, auditEventDeviceDelete, "device:"+deviceID, "delete", "failed", "device_not_found")
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
		return
	}

	// 设备与它名下的全部隧道定义在同一次原子落盘里删除：失败时两者都保留，
	// 不会出现「定义已删、设备还在」的半删除，也不会删除后 3 秒内崩溃复活。
	removed, err := s.stateStore.RemoveDeviceWithTunnels(deviceID)
	if err != nil {
		auditRequest(c, auditEventDeviceDelete, "device:"+deviceID, "delete", "failed", "persist_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete device and tunnel definitions"})
		return
	}
	if !removed {
		auditRequest(c, auditEventDeviceDelete, "device:"+deviceID, "delete", "failed", "device_not_found")
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
		return
	}

	// 状态已提交：清理运行时资源（pending 连接、加密上下文、监听器/端口/外部连接）。
	if info := s.deviceMgr.CompleteDeviceRemoval(deviceID); info != nil && info.Client != nil {
		closeClientConn(info.Client)
	}
	if s.tunnelManager != nil {
		s.tunnelManager.RemoveClientTunnelsRuntime(deviceID)
	}
	if client, ok := s.clients.Get(deviceID); ok {
		_ = sendDeviceDeleted(client, "device deleted by admin")
		closeClientConn(client)
		s.clients.Remove(deviceID)
	}

	auditRequest(c, auditEventDeviceDelete, "device:"+deviceID, "delete", "ok", "")
	c.JSON(http.StatusOK, gin.H{
		"device_id": deviceID,
		"status":    "deleted",
	})
}

// @Summary 修改设备配置
// @Description 更新别名、加密开关与设备级 IP 白名单。请求体字段：name、enc_enabled、ip_whitelist。
// @Tags device
// @Produce json
// @Param id path string true "设备 ID"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/devices/{id}/config [put]
func (s *Server) handleAPIUpdateDeviceConfig(c *gin.Context) {
	deviceID := c.Param("id")

	var req struct {
		Name        string   `json:"name"`
		EncEnabled  *bool    `json:"enc_enabled"`
		IPWhitelist []string `json:"ip_whitelist"`
	}
	if !decodeStrictJSON(c, &req) {
		return
	}
	if err := validateIPList(req.IPWhitelist); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	previous := s.stateStore.GetDeviceByID(deviceID)
	if previous == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
		return
	}
	encEnabled := previous.EncEnabled
	if req.EncEnabled != nil {
		encEnabled = *req.EncEnabled
	}

	device, err := s.deviceMgr.UpdateDeviceConfig(deviceID, req.Name, encEnabled, req.IPWhitelist)
	if err != nil {
		switch {
		case errors.Is(err, errDeviceNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, errDevicePersist):
			auditRequest(c, auditEventDeviceConfigUpdate, "device:"+deviceID, "update_config", "failed", "persist_failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist device configuration"})
		default:
			auditRequest(c, auditEventDeviceConfigUpdate, "device:"+deviceID, "update_config", "failed", "invalid_state")
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		}
		return
	}

	warning := ""
	if client, ok := s.clients.Get(deviceID); ok && s.handler != nil {
		cryptoChanged := previous.EncEnabled != device.EncEnabled || previous.EncKey != device.EncKey
		if cryptoChanged {
			// 加密开关/密钥变化影响数据面帧格式与密钥：关闭旧连接让 agent
			// 重连，在新握手 register_ok 里原子地拿到新配置，避免旧连接上
			// 的帧用新/旧密钥交错导致解密失败或明文错投。
			closeClientConn(client)
			warning = "device encryption configuration changed; the device will reconnect to apply it"
		} else {
			okPayload, err := s.handler.registerOKPayloadForDevice(device, client)
			if err == nil {
				err = sendRegisterUpdate(client, "enc_config_update", okPayload)
			}
			if err != nil {
				slog.Warn("failed to send register_update after device config change", "device_id", deviceID, "error", err)
				closeClientConn(client)
				warning = "device configuration saved; the device will reconnect to receive it"
			}
		}
	}

	auditRequest(c, auditEventDeviceConfigUpdate, "device:"+deviceID, "update_config", "ok", "",
		slog.Bool("enc_enabled", device.EncEnabled))
	resp := gin.H{
		"device_id":    device.ID,
		"name":         device.Name,
		"enc_enabled":  device.EncEnabled,
		"ip_whitelist": device.IPWhitelist,
	}
	if warning != "" {
		resp["warning"] = warning
	}
	c.JSON(http.StatusOK, resp)
}

// @Summary 重发设备密钥
// @Description 重新生成隧道加密密钥并通过设备签名通道下发；旧密钥立即失效。
// @Tags device
// @Produce json
// @Param id path string true "设备 ID"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Failure 500 {object} map[string]interface{}
// @Router /api/devices/{id}/regen-key [put]
func (s *Server) handleAPIRegenKey(c *gin.Context) {
	deviceID := c.Param("id")

	device, _, _, err := s.deviceMgr.RegenerateEncKey(deviceID)
	if err != nil {
		switch {
		case errors.Is(err, errDeviceNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, errDeviceNotAuthorized):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case errors.Is(err, errDevicePersist):
			auditRequest(c, auditEventDeviceRegenKey, "device:"+deviceID, "regen_key", "failed", "persist_failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist the regenerated encryption key"})
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		}
		return
	}

	warning := ""
	if client, ok := s.clients.Get(deviceID); ok {
		// 密钥已轮换并同步落盘：关闭旧连接让 agent 重连，通过 signed
		// register_ok 获取新密钥；避免旧 WS 上旧/新密钥帧交错。
		closeClientConn(client)
		warning = "encryption key rotated; the device will reconnect with the new key"
	}

	auditRequest(c, auditEventDeviceRegenKey, "device:"+deviceID, "regen_key", "ok", "",
		slog.Bool("enc_enabled", device.EncEnabled))
	resp := gin.H{
		"device_id": deviceID,
		"status":    "key_regenerated",
	}
	if warning != "" {
		resp["warning"] = warning
	}
	c.JSON(http.StatusOK, resp)
}

// @Summary 读取服务端设置
// @Description 端口范围、限流、心跳、白名单等运行时设置。
// @Tags settings
// @Produce json
// @Success 200 {object} server.ServerSettings
// @Failure 401 {object} map[string]interface{}
// @Router /api/settings [get]
func (s *Server) handleAPIGetSettings(c *gin.Context) {
	settings := s.stateStore.GetSettings()
	c.JSON(http.StatusOK, settings)
}

// @Summary 更新服务端设置
// @Description 只更新请求体里出现的字段（未出现的保持原值）；请求体形状与 GET 响应一致。
// @Tags settings
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{}
// @Router /api/settings [put]
func (s *Server) handleAPIUpdateSettings(c *gin.Context) {
	var req settingsUpdateRequest
	if !decodeStrictJSON(c, &req) {
		return
	}

	var validationErr error
	if err := s.UpdateSettings(func(settings *ServerSettings) {
		candidate := cloneSettings(*settings)
		applySettingsUpdate(&candidate, &req, &validationErr)
		if validationErr == nil {
			*settings = candidate
		}
	}); err != nil && validationErr == nil {
		auditRequest(c, auditEventSettingsUpdate, "settings", "update", "failed", "persist_failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist settings"})
		return
	}
	if validationErr != nil {
		auditRequest(c, auditEventSettingsUpdate, "settings", "update", "failed", "invalid_value")
		c.JSON(http.StatusBadRequest, gin.H{"error": validationErr.Error()})
		return
	}

	auditRequest(c, auditEventSettingsUpdate, "settings", "update", "ok", "")
	c.JSON(http.StatusOK, s.stateStore.GetSettings())
}

func applySettingsUpdate(settings *ServerSettings, req *settingsUpdateRequest, validationErr *error) {
	fail := func(message string) {
		if *validationErr == nil {
			*validationErr = fmt.Errorf("%s", message)
		}
	}

	if req.PortRangeStart != nil {
		if *req.PortRangeStart < 1 || *req.PortRangeStart > 65535 {
			fail("port_range_start must be in range 1-65535")
			return
		}
		settings.PortRangeStart = *req.PortRangeStart
	}
	if req.PortRangeEnd != nil {
		if *req.PortRangeEnd < 1 || *req.PortRangeEnd > 65535 {
			fail("port_range_end must be in range 1-65535")
			return
		}
		settings.PortRangeEnd = *req.PortRangeEnd
	}
	if settings.PortRangeStart > settings.PortRangeEnd {
		fail("port_range_start must be <= port_range_end")
		return
	}
	if req.MaxTunnelsPerClient != nil {
		if *req.MaxTunnelsPerClient < 0 || *req.MaxTunnelsPerClient > 10000 {
			fail("max_tunnels_per_client must be in range 0-10000")
			return
		}
		settings.MaxTunnelsPerClient = *req.MaxTunnelsPerClient
	}
	if req.DefaultLocalAddr != nil {
		addr := strings.TrimSpace(*req.DefaultLocalAddr)
		if addr == "" || len(addr) > 255 || strings.ContainsAny(addr, "\x00\r\n\t /?#@[]\\") {
			fail("default_local_addr is invalid")
			return
		}
		if strings.Contains(addr, ":") && net.ParseIP(addr) == nil {
			fail("default_local_addr must be a valid IP literal when it contains ':'")
			return
		}
		settings.DefaultLocalAddr = addr
	}
	if req.PublicHost != nil {
		host := strings.TrimSpace(*req.PublicHost)
		if len(host) > 255 || strings.ContainsAny(host, " \t\r\n/?#@") || strings.Contains(host, "://") {
			fail("public_host must be a bare host name or IP address")
			return
		}
		settings.PublicHost = host
	}
	if req.MaxConnPerMin != nil {
		if *req.MaxConnPerMin < 0 || *req.MaxConnPerMin > 1000000 {
			fail("max_conn_per_min must be in range 0-1000000")
			return
		}
		settings.MaxConnPerMin = *req.MaxConnPerMin
	}
	if req.ExternalConnPerMin != nil {
		// 与加载时的修复策略有意不对称：API 拒绝非法输入（不静默改），加载时
		// 修复脏值。下限是 1 而不是 0——这一项不可关闭，0 会让 SetLimit 清空
		// 计数表并全放行。
		if *req.ExternalConnPerMin < 1 || *req.ExternalConnPerMin > maxExternalConnPerMin {
			fail("external_conn_per_min must be in range 1-1000000")
			return
		}
		settings.ExternalConnPerMin = *req.ExternalConnPerMin
	}
	if req.LoginRateLimit != nil {
		if *req.LoginRateLimit < 0 || *req.LoginRateLimit > 1000000 {
			fail("login_rate_limit must be in range 0-1000000")
			return
		}
		settings.LoginRateLimit = *req.LoginRateLimit
	}
	if req.BlacklistThreshold != nil {
		if *req.BlacklistThreshold < 0 || *req.BlacklistThreshold > 1000000 {
			fail("blacklist_threshold must be in range 0-1000000")
			return
		}
		settings.BlacklistThreshold = *req.BlacklistThreshold
	}
	if req.MaxBodySizeMB != nil {
		if *req.MaxBodySizeMB < 0 || *req.MaxBodySizeMB > 1024 {
			fail("max_body_size_mb must be in range 0-1024")
			return
		}
		settings.MaxBodySizeMB = *req.MaxBodySizeMB
	}
	if req.HeartbeatInterval != nil {
		if *req.HeartbeatInterval < 1 || *req.HeartbeatInterval > 86400 {
			fail("heartbeat_interval must be in range 1-86400")
			return
		}
		settings.HeartbeatInterval = *req.HeartbeatInterval
	}
	if req.HeartbeatTimeout != nil {
		if *req.HeartbeatTimeout < 1 || *req.HeartbeatTimeout > 86400 {
			fail("heartbeat_timeout must be in range 1-86400")
			return
		}
		settings.HeartbeatTimeout = *req.HeartbeatTimeout
	}
	if req.GlobalWhitelist != nil {
		if err := validateIPList(req.GlobalWhitelist); err != nil {
			fail(err.Error())
			return
		}
		settings.GlobalWhitelist = deduplicateIPs(req.GlobalWhitelist)
	}
}

// @Summary 备份状态
// @Description 最近一次成功备份（以及最近一次恢复）的时间与产物标识。数据来自 data/backup-ledger.json，备份本身由 goremote-server backup 子命令执行。从未备份过时各字段为空字符串、last_size 为 0。
// @Tags backup
// @Produce json
// @Success 200 {object} server.BackupStatusResponse
// @Failure 401 {object} map[string]interface{}
// @Router /api/backup/status [get]
func (s *Server) handleAPIBackupStatus(c *gin.Context) {
	c.JSON(http.StatusOK, BackupStatus(s.config.DataDir()))
}
