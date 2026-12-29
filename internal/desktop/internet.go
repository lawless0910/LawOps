package desktop

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lawless0910/LawOps/internal/audit"
	"github.com/lawless0910/LawOps/internal/config"
	"github.com/lawless0910/LawOps/internal/proxy/policy"
	"github.com/lawless0910/LawOps/internal/sshx"
	"github.com/lawless0910/LawOps/internal/uplink"
)

// Internet states of a tab (TabState.Internet.State).
const (
	NetOff      = ""
	NetStarting = "starting"
	NetOn       = "on"
	NetStopping = "stopping"
)

// PromptConfirm asks a yes/no question; it has no fields.
const PromptConfirm = "confirm"

// Kinds of internet session. Both run the same way (guard, forward, proxy
// on this computer) and put the server back the same way; only the proxy
// policy differs.
const (
	// ModeRepo ("Proxy repo"): the domains of the profiles in config.yaml.
	ModeRepo = "repo"
	// ModeInternet ("Proxy internet"): any public address on ports 80 and
	// 443. Private and local addresses stay blocked.
	ModeInternet = "internet"
)

// InternetState is a tab's internet session, for the UI.
type InternetState struct {
	State   string   `json:"state"`
	Mode    string   `json:"mode,omitempty"`  // ModeRepo or ModeInternet
	Until   int64    `json:"until,omitempty"` // unix ms
	Applied []string `json:"applied,omitempty"`
	Domains []string `json:"domains,omitempty"`
}

// UplinkOptions enables the Internet button of a tab.
type UplinkOptions struct {
	// Config loads config.yaml; it is called for every session, so edits
	// apply to the next one.
	Config func() (*config.Config, error)
	Audit  audit.Sink
	// StopWait bounds how long closing a tab or the app waits for the
	// guard to put the server back. Default 10s; after that the SSH
	// connection closes anyway and the guard reverts on its own.
	StopWait time.Duration
	// Adjust, if set, changes each session's options (tests).
	Adjust func(*uplink.Options)
}

func (o *UplinkOptions) stopWait() time.Duration {
	if o == nil || o.StopWait <= 0 {
		return 10 * time.Second
	}
	return o.StopWait
}

var errNoTab = errors.New("tab chưa kết nối tới server")

// InternetOn gives the tab's server internet access through this computer
// (spec sections 5 and 8): it checks the guard, offers to install it, and
// starts a session on the tab's SSH connection. mode is ModeRepo or
// ModeInternet; the latter is confirmed first. Progress and the result go
// to the terminal and the tab state. A tab has one session at a time.
func (m *Manager) InternetOn(id, mode string) error {
	if m.opts.Uplink == nil {
		return errors.New("bản LawOps này không bật tính năng Internet")
	}
	if mode != ModeRepo && mode != ModeInternet {
		return fmt.Errorf("không biết chế độ proxy %q", mode)
	}
	t, err := m.get(id)
	if err != nil {
		return err
	}
	t.mu.Lock()
	if t.client == nil || t.state.State != StateConnected {
		t.mu.Unlock()
		return errNoTab
	}
	if t.state.Internet.State != NetOff {
		t.mu.Unlock()
		return nil
	}
	client, gen := t.client, t.gen
	ctx, cancel := context.WithCancel(context.Background())
	t.netCancel = cancel
	t.mu.Unlock()
	t.setState(gen, func(s *TabState) { s.Internet = InternetState{State: NetStarting, Mode: mode} })
	go t.internet(ctx, cancel, client, gen, mode)
	return nil
}

// modeName is how the UI names a mode.
func modeName(mode string) string {
	if mode == ModeInternet {
		return "Proxy internet"
	}
	return "Proxy repo"
}

// InternetOff ends the tab's internet session; the guard puts the server
// back as it was. A session still starting is cancelled.
func (m *Manager) InternetOff(id string) error {
	t, err := m.get(id)
	if err != nil {
		return err
	}
	t.mu.Lock()
	sess, cancel, gen := t.net, t.netCancel, t.gen
	t.mu.Unlock()
	if sess == nil {
		if cancel != nil {
			cancel()
		}
		return nil
	}
	t.setState(gen, func(s *TabState) {
		if s.Internet.State == NetOn {
			s.Internet.State = NetStopping
		}
	})
	go sess.Stop()
	return nil
}

// UninstallGuard removes proxy-guard and everything it installed from
// the tab's server (asking for the sudo password if needed).
func (m *Manager) UninstallGuard(id string) error {
	t, err := m.get(id)
	if err != nil {
		return err
	}
	t.mu.Lock()
	client, gen, busy := t.client, t.gen, t.net != nil || t.netCancel != nil
	t.mu.Unlock()
	if client == nil {
		return errNoTab
	}
	if busy {
		return errors.New("hãy tắt Internet của tab này trước")
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		t.netNote(gen, "Đang gỡ proxy-guard khỏi server…")
		err := uplink.Uninstall(ctx, client, t.sudoPassword(ctx, "Gỡ cài đặt"))
		if err != nil {
			t.netError(gen, "Không gỡ được proxy-guard: "+describeUplinkError(err, t.target))
			return
		}
		t.netNote(gen, "Đã gỡ proxy-guard, sudoers và proxy-sweep.service khỏi server.")
	}()
	return nil
}

// internet runs one session from the check to its end.
func (t *tab) internet(ctx context.Context, cancel context.CancelFunc, client *sshx.Client, gen int, mode string) {
	defer cancel()
	sess, err := t.startInternet(ctx, client, gen, mode)
	t.mu.Lock()
	t.netCancel = nil
	live := err == nil && !t.closed && t.gen == gen
	if live {
		t.net = sess
	}
	t.mu.Unlock()
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, uplink.ErrCancelled) {
			t.netError(gen, "Không bật được "+modeName(mode)+": "+describeUplinkError(err, t.target))
		} else {
			t.netNote(gen, "Đã huỷ bật "+modeName(mode)+".")
		}
		t.setState(gen, func(s *TabState) { s.Internet = InternetState{} })
		return
	}
	if !live { // the tab closed or reconnected meanwhile
		sess.Stop()
		return
	}
	t.setState(gen, func(s *TabState) {
		s.Internet = InternetState{State: NetOn, Mode: mode, Until: sess.Ready.Expires.UnixMilli(), Applied: sess.Ready.Applied, Domains: t.netDomains}
	})
	t.printReady(gen, sess, mode)

	<-sess.Done()
	t.mu.Lock()
	if t.net == sess {
		t.net = nil
	}
	t.mu.Unlock()
	t.printEnd(gen, sess.Result(), contains(sess.Ready.Applied, "shell"), mode)
	t.setState(gen, func(s *TabState) { s.Internet = InternetState{} })
}

func (t *tab) startInternet(ctx context.Context, client *sshx.Client, gen int, mode string) (*uplink.Session, error) {
	uo := t.m.opts.Uplink
	cfg, err := uo.Config()
	if err != nil {
		return nil, fmt.Errorf("config.yaml: %w", err)
	}
	if mode == ModeInternet {
		if err := t.confirmOpen(ctx, time.Duration(cfg.Defaults.TTL)); err != nil {
			return nil, err
		}
	}
	t.netNote(gen, "Đang kiểm tra proxy-guard trên server…")
	g, err := uplink.Check(ctx, client)
	if err != nil {
		return nil, err
	}
	if !g.Usable() {
		if err := t.installGuard(ctx, client, gen, g); err != nil {
			return nil, err
		}
		if g, err = uplink.Check(ctx, client); err != nil {
			return nil, err
		}
		if !g.Usable() {
			if g.Problem != "" {
				return nil, errors.New("guard vẫn chưa dùng được sau khi cài: " + g.Problem)
			}
			return nil, errors.New("sudo vẫn chưa cho user " + t.target.User + " chạy proxy-guard sau khi cài")
		}
	}

	distro := config.ParseOSRelease(g.OSRelease)
	var (
		pol      *policy.Policy
		domains  []string
		starting string
	)
	if mode == ModeInternet {
		if pol, err = cfg.OpenPolicy(); err != nil {
			return nil, fmt.Errorf("config.yaml: %w", err)
		}
		starting = "Đang bật Proxy internet (mọi địa chỉ công khai, port 80 và 443)…"
	} else {
		profiles := cfg.ProfilesFor(t.target.Host, distro)
		if pol, err = cfg.Policy(profiles); err != nil {
			return nil, fmt.Errorf("config.yaml: %w", err)
		}
		domains = cfg.Domains(profiles)
		if len(domains) == 0 && len(cfg.AllowCIDRs) == 0 {
			name := distro.ID
			if name == "" {
				name = "không rõ"
			}
			return nil, fmt.Errorf("chưa có domain nào được phép cho server này (distro: %s). Thêm một profile cho nó trong config.yaml, hoặc dùng Proxy internet", name)
		}
		starting = "Đang bật Proxy repo (profile: " + strings.Join(profiles, ", ") + ")…"
	}
	t.mu.Lock()
	t.netDomains = domains
	t.mu.Unlock()

	o := uplink.Options{
		Host:      t.target.Host,
		Policy:    pol,
		Label:     mode,
		TTL:       time.Duration(cfg.Defaults.TTL),
		Idle:      time.Duration(cfg.Defaults.Idle),
		Apply:     distro.Modules(),
		RateLimit: cfg.RateLimit(),
		Audit:     uo.Audit,
		OnMessage: func(msg uplink.Message) {
			if msg.Kind == "WARN" {
				t.print(gen, "\r\n"+yellow("[lawops] "+msg.Module+": "+msg.Text))
			} else if !strings.HasPrefix(msg.Text, "ending: ") {
				t.print(gen, "\r\n"+dim("[lawops] "+msg.Text))
			}
		},
	}
	if uo.Adjust != nil {
		uo.Adjust(&o)
	}
	t.netNote(gen, starting)
	return uplink.Start(ctx, client, o)
}

// confirmOpen asks before a "Proxy internet" session: unlike Proxy repo,
// it lets the server reach any public address.
func (t *tab) confirmOpen(ctx context.Context, ttl time.Duration) error {
	a, err := t.m.prompts.ask(ctx, PromptRequest{
		TabID:   t.id,
		Kind:    PromptConfirm,
		Title:   "Bật Proxy internet?",
		Confirm: "Bật Proxy internet",
		Message: t.target.Host + " sẽ vào được mọi địa chỉ công khai trên Internet (port 80 và 443) qua máy này, " +
			"tối đa " + hours(ttl) + ", cho tới khi tắt, đóng tab hoặc tắt app.",
		Note: "Mạng nội bộ, mạng LAN và chính máy này vẫn bị chặn. Tắt là server trở về như trước khi bật. " +
			"Chỉ cần kho cài gói thì dùng Proxy repo.",
	})
	if err != nil {
		return err
	}
	if !a.ok {
		return uplink.ErrCancelled
	}
	return nil
}

// hours writes a TTL for people: "8 giờ", "30 phút", "1 giờ 30 phút".
func hours(d time.Duration) string {
	d = d.Round(time.Minute)
	h, m := int(d.Hours()), int(d.Minutes())%60
	switch {
	case h == 0:
		return fmt.Sprintf("%d phút", m)
	case m == 0:
		return fmt.Sprintf("%d giờ", h)
	}
	return fmt.Sprintf("%d giờ %d phút", h, m)
}

// installGuard asks before installing the guard, then installs it with
// sudo (asking for the password only when sudo wants one).
func (t *tab) installGuard(ctx context.Context, client *sshx.Client, gen int, g uplink.GuardInfo) error {
	pr := PromptRequest{
		TabID:   t.id,
		Kind:    PromptConfirm,
		Title:   "Cài proxy-guard lên server?",
		Confirm: "Cài đặt",
		Note: "Sẽ cài: " + "/usr/local/sbin/proxy-guard, /etc/sudoers.d/proxy-guard (chỉ cho phép " +
			"guard start/status/sweep) và proxy-sweep.service (dọn dẹp khi server khởi động lại). " +
			"Cần quyền sudo một lần. Gỡ được bằng menu của tab.",
	}
	switch {
	case g.Problem != "":
		pr.Title = "Cài lại proxy-guard?"
		pr.Message = "proxy-guard trên " + t.target.Host + " không dùng được: " + g.Problem + ". Cài lại bản của LawOps này?"
	case g.Present && !g.Allowed:
		pr.Message = "Server đã có proxy-guard nhưng chưa cho phép user " + t.target.User + " dùng. Cài cho user này?"
	default:
		pr.Message = "Để " + t.target.Host + " dùng Internet qua máy này, LawOps cần cài proxy-guard: " +
			"script chạy bằng root, cấu hình proxy trong lúc phiên mở và trả server về như cũ khi phiên kết thúc."
	}
	a, err := t.m.prompts.ask(ctx, pr)
	if err != nil {
		return err
	}
	if !a.ok {
		return uplink.ErrCancelled
	}
	t.netNote(gen, "Đang cài proxy-guard…")
	if err := uplink.Install(ctx, client, t.target.User, t.sudoPassword(ctx, "Cài đặt")); err != nil {
		return err
	}
	t.netNote(gen, "Đã cài proxy-guard.")
	return nil
}

// sudoPassword asks for the sudo password through a prompt. It is used for
// that one command and never kept.
func (t *tab) sudoPassword(ctx context.Context, confirm string) uplink.PasswordFunc {
	return func(retry bool) (string, bool) {
		pr := PromptRequest{
			TabID:   t.id,
			Kind:    PromptSecret,
			Title:   "Mật khẩu sudo",
			Message: "sudo trên " + t.target.String() + " cần mật khẩu của " + t.target.User + ".",
			Note:    "Mật khẩu chỉ dùng cho lệnh này, LawOps không lưu lại.",
			Fields:  []PromptField{{Label: "Mật khẩu sudo", Secret: true}},
			Confirm: confirm,
		}
		if retry {
			pr.Error = "Mật khẩu không đúng, hãy thử lại."
		}
		a, err := t.m.prompts.ask(ctx, pr)
		if err != nil || !a.ok || len(a.values) != 1 {
			return "", false
		}
		return a.values[0], true
	}
}

// stopInternet ends the tab's session, if any, waiting up to StopWait for
// the guard's verdict. Called before the SSH connection goes away.
func (t *tab) stopInternet() {
	t.mu.Lock()
	sess, cancel := t.net, t.netCancel
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if sess == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		sess.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(t.m.opts.Uplink.stopWait()):
	}
}

func (t *tab) printReady(gen int, s *uplink.Session, mode string) {
	r := s.Ready
	until := r.Expires.Format("15:04")
	lines := []string{green("[Internet] Đã bật " + modeName(mode) + ": " + t.target.Host + " dùng Internet qua máy này đến " + until + ".")}
	applied := strings.Join(r.Applied, ", ")
	var sk []string
	for _, x := range r.Skipped {
		// Modules the server does not have (podman, usually) are no news.
		if x.Reason != "not-found" {
			sk = append(sk, x.Module+" ("+x.Reason+")")
		}
	}
	if len(sk) > 0 {
		applied += " · bỏ qua: " + strings.Join(sk, ", ")
	}
	lines = append(lines, dim("[Internet] Đã áp dụng: "+applied))
	t.mu.Lock()
	domains := t.netDomains
	t.mu.Unlock()
	if mode == ModeInternet {
		lines = append(lines, dim("[Internet] Cho phép: mọi địa chỉ công khai, port 80 và 443. Mạng nội bộ và máy này vẫn bị chặn."))
	} else {
		lines = append(lines, dim("[Internet] Chỉ cho phép: "+strings.Join(domains, ", ")))
	}
	if idle := s.IdleTimeout(); idle > 0 {
		lines = append(lines, dim(fmt.Sprintf("[Internet] Tự tắt sau %v không dùng, hoặc khi đóng tab/ngắt kết nối; server sẽ trở về như cũ.", idle)))
	}
	hint := "[Internet] sudo apt update dùng được ngay. Shell đang mở chưa có biến proxy: chạy  . /etc/profile.d/zz-proxy.sh  (shell mới tự có)."
	if !contains(r.Applied, "apt") {
		hint = "[Internet] Shell đang mở chưa có biến proxy: chạy  . /etc/profile.d/zz-proxy.sh  (shell mới tự có)."
	}
	if !contains(r.Applied, "shell") {
		hint = ""
	}
	if hint != "" {
		lines = append(lines, dim(hint))
	}
	t.print(gen, "\r\n"+strings.Join(lines, "\r\n")+"\r\n")
}

var endReasons = map[string]string{
	"stop":            "theo yêu cầu",
	"idle":            "không có request nào trong thời gian chờ",
	"ttl":             "hết thời gian của phiên",
	"auth_abuse":      "có tiến trình trên server dùng sai token proxy nhiều lần",
	"no-heartbeat":    "guard không nhận được heartbeat",
	"eof":             "kênh điều khiển bị đóng",
	"firewall-lost":   "firewall của phiên bị gỡ và không dựng lại được",
	"guard_exit":      "guard dừng bất ngờ",
	"connection_lost": "mất kết nối SSH",
}

func (t *tab) printEnd(gen int, r uplink.Result, shell bool, mode string) {
	why := endReasons[r.Reason]
	if why == "" {
		why = r.Reason
	}
	off := "[Internet] Đã tắt " + modeName(mode) + " ("
	switch {
	case r.OK():
		t.print(gen, "\r\n"+green(off+why+"). Server đã trở về như trước khi bật.")+"\r\n")
	case strings.HasPrefix(r.Reverted, "partial"):
		t.print(gen, "\r\n"+yellow(off+why+") nhưng guard chưa gỡ hết: "+
			strings.TrimSpace(strings.TrimPrefix(r.Reverted, "partial"))+
			". Lần bật sau guard sẽ tự dọn trước.")+"\r\n")
	default:
		t.print(gen, "\r\n"+yellow(off+why+"). Chưa nhận được xác nhận từ guard: "+
			"guard trên server tự trả lại cấu hình khi mất kết nối (trong khoảng 20 giây).")+"\r\n")
	}
	if shell {
		// A shell that loaded the settings keeps them; its tools would now
		// fail to reach the closed port instead of going direct.
		t.print(gen, dim("[Internet] Shell nào đã nạp biến proxy thì gõ  unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY  (shell mới thì không cần).")+"\r\n")
	}
}

func (t *tab) netNote(gen int, s string) { t.print(gen, "\r\n"+dim("[Internet] "+s)+"\r\n") }

func (t *tab) netError(gen int, s string) {
	t.print(gen, "\r\n"+red("[Internet] "+strings.ReplaceAll(s, "\n", "\r\n"))+"\r\n")
}

// describeUplinkError turns an uplink error into Vietnamese.
func describeUplinkError(err error, target sshx.Target) string {
	var (
		ge *uplink.GuardError
		fe *uplink.ForwardError
		se *uplink.SudoError
		sc *uplink.ScriptError
	)
	switch {
	case errors.Is(err, uplink.ErrNotInstalled):
		return "sudo không cho user " + target.User + " chạy proxy-guard mà không cần mật khẩu (guard chưa được cài cho user này)."
	case errors.As(err, &ge):
		switch ge.Code {
		case "busy":
			return "server đang có một phiên Internet khác (" + ge.Text + "). Mỗi server chỉ mở một phiên một lúc."
		case "no_systemd":
			return "server cần systemd 239 trở lên (chế độ legacy chưa được hỗ trợ)."
		case "no_firewall":
			return "server không có nft hoặc iptables (owner match) nên không bảo vệ được cổng proxy; LawOps không bật."
		case "exposed":
			return "sshd trên server mở cổng forward ra ngoài 127.0.0.1 (GatewayPorts=yes?). LawOps không bật để proxy không lộ ra mạng."
		case "no_forward":
			return "guard không thấy cổng forward trên 127.0.0.1 của server."
		case "firewall":
			return "guard không dựng được firewall cho phiên: " + ge.Text
		case "no_sudo":
			return "guard phải được chạy qua sudo."
		}
		return "guard từ chối (" + ge.Code + "): " + ge.Text
	case errors.As(err, &fe):
		return "server không cho mở port forward. Kiểm tra AllowTcpForwarding trong /etc/ssh/sshd_config (và SELinux)."
	case errors.As(err, &se):
		switch {
		case se.NotSudoer():
			return "user " + target.User + " không có quyền sudo trên server nên không cài được guard."
		case se.BadPassword():
			return "sai mật khẩu sudo quá số lần cho phép."
		}
		return "sudo từ chối: " + se.Output
	case errors.As(err, &sc):
		return "cài đặt trên server thất bại: " + sc.Text
	case errors.Is(err, context.DeadlineExceeded):
		return "hết thời gian chờ server trả lời."
	}
	return err.Error()
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func green(s string) string  { return "\x1b[38;5;78m" + s + "\x1b[0m" }
func yellow(s string) string { return "\x1b[38;5;221m" + s + "\x1b[0m" }
