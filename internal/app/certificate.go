package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"stunturn/internal/httpx"
	"stunturn/internal/model"
	"stunturn/internal/security"
)

type DNSCheck struct {
	Domain  string   `json:"domain"`
	IPv4    []string `json:"ipv4"`
	IPv6    []string `json:"ipv6"`
	Ready   bool     `json:"ready"`
	Message string   `json:"message"`
}

func (g *Gateway) checkDNS(ctx context.Context, domain string) DNSCheck {
	result := DNSCheck{Domain: domain, IPv4: []string{}, IPv6: []string{}}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", domain)
	if err != nil {
		result.Message = "未查询到 DNS 解析，请先添加 A 记录"
		return result
	}
	matched := true
	for _, ip := range ips {
		if ip.To4() != nil {
			result.IPv4 = append(result.IPv4, ip.String())
			if ip.String() != g.config.PublicIP {
				matched = false
			}
		} else {
			result.IPv6 = append(result.IPv6, ip.String())
		}
	}
	result.Ready = matched && len(result.IPv4) > 0 && len(result.IPv6) == 0
	if result.Ready {
		result.Message = "A 记录已指向当前公网节点；申请时还需确保公网 TCP 80 可达"
	} else {
		result.Message = "请将所有 A 记录指向 " + g.config.PublicIP + "；当前版本要求移除 AAAA 记录后再申请"
	}
	return result
}

func (g *Gateway) requestCertificate(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Domain   string `json:"domain"`
		Email    string `json:"email"`
		AgreeTOS bool   `json:"agree_tos"`
		Method   string `json:"method"`
		DNSZone  string `json:"dns_zone"`
	}
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	input.Domain = normalizedDomain(input.Domain)
	input.Email = strings.TrimSpace(input.Email)
	if input.Method == "" {
		input.Method = "http01"
	}
	if input.Method != "http01" && input.Method != "dns_manual" && input.Method != "dns_api" {
		httpx.Error(w, 400, errors.New("验证方式无效"))
		return
	}
	baseDomain := strings.TrimPrefix(input.Domain, "*.")
	addr, err := mail.ParseAddress(input.Email)
	if !model.ValidDomain(baseDomain) || (strings.HasPrefix(input.Domain, "*.") && input.Method == "http01") || err != nil || addr.Address != input.Email || len(input.Email) > 254 || !input.AgreeTOS {
		httpx.Error(w, 400, errors.New("请填写有效域名、邮箱，并同意 Let's Encrypt 服务条款"))
		return
	}
	if g.config.CertificateHelper == "" {
		httpx.Error(w, 503, errors.New("证书申请组件尚未配置"))
		return
	}
	if input.Method == "http01" {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		dns := g.checkDNS(ctx, input.Domain)
		if !dns.Ready {
			httpx.Reply(w, 400, map[string]any{"error": dns.Message, "dns": dns})
			return
		}
	}
	if input.Method == "dns_api" {
		input.DNSZone = normalizedDomain(input.DNSZone)
		found := false
		for _, p := range g.store.snapshot().DNSProviders {
			if p.Zone == input.DNSZone && (g.plane == nil || !g.plane.active || p.OwnerID == g.plane.config.ID) {
				found = true
			}
		}
		if !found || !model.ValidDomain(input.DNSZone) || (baseDomain != input.DNSZone && !strings.HasSuffix(baseDomain, "."+input.DNSZone)) {
			httpx.Error(w, 400, errors.New("请先配置并选择管理该域名的 DNS API 区域"))
			return
		}
	}
	g.certMu.Lock()
	if g.certBusy {
		g.certMu.Unlock()
		httpx.Error(w, 409, errors.New("已有证书任务正在运行，请稍后重试"))
		return
	}
	g.certBusy = true
	g.certMu.Unlock()
	cert := Certificate{Domain: input.Domain, Email: input.Email, Status: "issuing", Message: "正在创建域名验证任务", UpdatedAt: time.Now().UTC(), Method: input.Method, DNSZone: input.DNSZone, JobID: security.RandomID(), AutoRenew: input.Method != "dns_manual"}
	if g.plane != nil && g.plane.active {
		cert.OwnerID = g.plane.config.ID
	}
	err = g.store.update(func(d *DiskState) error {
		for i, c := range d.Certificates {
			if c.Domain == cert.Domain {
				if cert.OwnerID != "" && c.OwnerID != cert.OwnerID {
					return errors.New("请在证书所属节点操作")
				}
				if time.Since(c.UpdatedAt) < time.Minute {
					return errors.New("同一域名请间隔至少一分钟重试")
				}
				cert.Installed = c.Installed || c.Status == "issued"
				cert.ExpiresAt = c.ExpiresAt
				d.Certificates[i] = cert
				audit(d, "certificate.request", cert.Domain)
				return nil
			}
		}
		if len(d.Certificates) >= 64 {
			return errors.New("最多管理 64 个域名证书")
		}
		d.Certificates = append(d.Certificates, cert)
		audit(d, "certificate.request", cert.Domain)
		return nil
	})
	if err != nil {
		g.certMu.Lock()
		g.certBusy = false
		g.certMu.Unlock()
		httpx.Error(w, 400, err)
		return
	}
	go g.issueCertificate(cert)
	httpx.Reply(w, http.StatusAccepted, cert)
}

func (g *Gateway) issueCertificate(cert Certificate) {
	defer func() { g.certMu.Lock(); g.certBusy = false; g.certMu.Unlock() }()
	timeout := 9 * time.Minute
	if cert.Method == "dns_api" {
		timeout = 12 * time.Minute
	}
	if cert.Method == "dns_manual" {
		timeout = 35 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := []string{"issue", cert.Domain, cert.Email}
	if cert.Method == "dns_manual" {
		args = []string{"issue-dns-manual", cert.Domain, cert.Email, cert.JobID}
	}
	if cert.Method == "dns_api" {
		args = []string{"issue-dns-api", cert.Domain, cert.Email, cert.DNSZone, cert.JobID}
	}
	cmd := exec.CommandContext(ctx, "sudo", append([]string{"-n", g.config.CertificateHelper}, args...)...)
	output, err := cmd.CombinedOutput()
	cert.UpdatedAt = time.Now().UTC()
	if err != nil {
		cert.Status = "failed"
		cert.Message = fmt.Sprintf("申请失败：%s", strings.TrimSpace(string(output)))
		if len(cert.Message) > 4000 {
			cert.Message = cert.Message[:4000]
		}
		if len(output) == 0 {
			cert.Message = "证书组件执行失败，请检查服务日志"
		}
	} else {
		var result struct {
			ExpiresAt    time.Time `json:"expires_at"`
			Installed    *bool     `json:"installed"`
			IngressError string    `json:"ingress_error"`
		}
		if json.Unmarshal(output, &result) != nil {
			cert.Status = "failed"
			cert.Message = "证书组件返回格式无效，请检查服务日志"
		} else {
			cert.Status = "issued"
			cert.Installed = result.Installed == nil || *result.Installed
			cert.ExpiresAt = result.ExpiresAt
			cert.Message = "证书已签发并安装，自动续期已启用"
			if !cert.AutoRenew {
				cert.Message = "证书已签发并安装；手动 TXT 验证需要在到期前重新申请"
			}
			if result.IngressError != "" {
				cert.Message = result.IngressError
			}
		}
	}
	if err := g.store.updateExecution(func(d *DiskState) error {
		for i, c := range d.Certificates {
			if c.Domain == cert.Domain {
				d.Certificates[i] = cert
			}
		}
		audit(d, "certificate."+cert.Status, cert.Domain)
		return nil
	}); err != nil {
		slog.Error("certificate state persistence failed", "domain", cert.Domain, "error", err)
	}
}

var dnsJobPattern = regexp.MustCompile(`^[a-f0-9]{48}$`)

func (g *Gateway) dnsJobsPath() string {
	if g.config.DNSJobsPath != "" {
		return g.config.DNSJobsPath
	}
	return "/var/lib/stun-turn-dns-jobs"
}

func (g *Gateway) certificateViews(certs []Certificate) []Certificate {
	for i := range certs {
		c := &certs[i]
		if g.plane != nil && g.plane.active && c.OwnerID != "" && c.OwnerID != g.plane.config.ID {
			c.Status = "remote"
			c.Message = "所属节点：" + c.OwnerID
			c.Installed = false
			continue
		}
		if c.Status == "issuing" && c.Method == "dns_manual" && dnsJobPattern.MatchString(c.JobID) {
			data, err := os.ReadFile(filepath.Join(g.dnsJobsPath(), c.JobID, "challenge.json"))
			if err != nil {
				continue
			}
			var challenge DNSChallenge
			if json.Unmarshal(data, &challenge) == nil {
				c.Challenge = &challenge
				if challenge.Status == "waiting_dns" {
					c.Status = "waiting_dns"
					c.Message = "请添加 TXT 记录，生效后点击检查并继续"
				}
			}
		}
	}
	return certs
}

func (g *Gateway) dnsAction(w http.ResponseWriter, r *http.Request) {
	job := r.PathValue("job")
	if !dnsJobPattern.MatchString(job) {
		httpx.Error(w, 400, errors.New("任务 ID 无效"))
		return
	}
	found := false
	for _, c := range g.store.snapshot().Certificates {
		if c.JobID == job && c.Status == "issuing" && c.Method == "dns_manual" && (g.plane == nil || !g.plane.active || c.OwnerID == g.plane.config.ID) {
			found = true
		}
	}
	if !found {
		httpx.Error(w, 409, errors.New("任务已结束或不存在，请刷新页面"))
		return
	}
	var input struct {
		ChallengeID string `json:"challenge_id"`
	}
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	operation := "dns-cancel"
	args := []string{operation, job}
	if r.PathValue("action") == "confirm" {
		operation = "dns-confirm"
		if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(input.ChallengeID) {
			httpx.Error(w, 400, errors.New("验证记录 ID 无效"))
			return
		}
		args = []string{operation, job, input.ChallengeID}
	} else if r.PathValue("action") != "cancel" {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "sudo", append([]string{"-n", g.config.CertificateHelper}, args...)...).CombinedOutput()
	if err != nil {
		httpx.Error(w, 400, errors.New(strings.TrimSpace(string(output))))
		return
	}
	var result map[string]any
	if json.Unmarshal(output, &result) != nil {
		httpx.Error(w, 500, errors.New("DNS 组件返回无效响应"))
		return
	}
	httpx.Reply(w, 200, result)
}

func (g *Gateway) configureDNS(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Provider    string         `json:"provider"`
		Zone        string         `json:"zone"`
		Credentials map[string]any `json:"credentials"`
	}
	if err := httpx.Decode(w, r, &input); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	input.Zone = normalizedDomain(input.Zone)
	if g.plane != nil && g.plane.active {
		if err := g.plane.prepare(); err != nil {
			httpx.Error(w, 503, err)
			return
		}
		for _, provider := range g.store.snapshot().DNSProviders {
			if provider.Zone == input.Zone && provider.OwnerID != g.plane.config.ID {
				httpx.Error(w, 409, errors.New("请在凭据所属节点操作"))
				return
			}
		}
	}
	if !regexp.MustCompile(`^(webhook|lexicon:[a-z0-9_]{1,48})$`).MatchString(input.Provider) || !model.ValidDomain(input.Zone) || len(input.Credentials) == 0 || len(input.Credentials) > 64 {
		httpx.Error(w, 400, errors.New("请填写 DNS 区域、驱动与凭据"))
		return
	}
	if g.config.CertificateHelper == "" {
		httpx.Error(w, 503, errors.New("证书组件尚未配置"))
		return
	}
	payload, _ := json.Marshal(input)
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sudo", "-n", g.config.CertificateHelper, "configure-dns")
	cmd.Stdin = bytes.NewReader(payload)
	output, err := cmd.CombinedOutput()
	if err != nil {
		httpx.Error(w, 400, errors.New("凭据验证失败："+strings.TrimSpace(string(output))))
		return
	}
	var provider DNSProvider
	if json.Unmarshal(output, &provider) != nil {
		httpx.Error(w, 500, errors.New("DNS 组件返回无效响应"))
		return
	}
	if g.plane != nil && g.plane.active {
		provider.OwnerID = g.plane.config.ID
	}
	err = g.store.update(func(d *DiskState) error {
		found := false
		for i, p := range d.DNSProviders {
			if p.Zone == provider.Zone {
				d.DNSProviders[i] = provider
				found = true
			}
		}
		if !found {
			d.DNSProviders = append(d.DNSProviders, provider)
		}
		audit(d, "dns.configure", provider.Zone)
		return nil
	})
	if err != nil {
		httpx.Error(w, 500, err)
		return
	}
	httpx.Reply(w, 200, provider)
}

// Driver metadata is local runtime capability, never an authority write or a
// credential projection. All installed automatic drivers use dns_api renewal.
func (g *Gateway) dnsDrivers(w http.ResponseWriter, r *http.Request) {
	if g.config.CertificateHelper == "" {
		httpx.Error(w, 503, errors.New("证书组件尚未配置"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "sudo", "-n", g.config.CertificateHelper, "dns-drivers").Output()
	if err != nil || len(output) > 65536 {
		httpx.Error(w, 503, errors.New("DNS 驱动目录不可用"))
		return
	}
	var result struct {
		Version int               `json:"version"`
		Drivers []json.RawMessage `json:"drivers"`
		Runtime string            `json:"runtime"`
	}
	if json.Unmarshal(output, &result) != nil || result.Version != 1 {
		httpx.Error(w, 503, errors.New("DNS 驱动协议不兼容"))
		return
	}
	httpx.Reply(w, 200, result)
}
