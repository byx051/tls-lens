package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Cert struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	SANs      []string  `json:"sans,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DaysLeft  int       `json:"days_left"`
	Key       string    `json:"key"`
	SigAlg    string    `json:"signature"`
	Serial    string    `json:"serial"`
	SelfSign  bool      `json:"self_signed"`
}

type Report struct {
	Target    string   `json:"target"`
	IP        string   `json:"ip,omitempty"`
	Version   string   `json:"version,omitempty"`
	Cipher    string   `json:"cipher,omitempty"`
	ALPN      string   `json:"alpn,omitempty"`
	Supported []string `json:"supported"`
	Chain     []Cert   `json:"chain,omitempty"`
	Trusted   bool     `json:"trusted"`
	TrustErr  string   `json:"trust_error,omitempty"`
	NameOK    bool     `json:"hostname_match"`
	HSTS      string   `json:"hsts,omitempty"`
	HSTSAge   int      `json:"hsts_max_age"`
	Redirect  string   `json:"http_redirect,omitempty"`
	Grade     string   `json:"grade"`
	Notes     []string `json:"notes"`
	Err       string   `json:"error,omitempty"`
}

var versions = []struct {
	v    uint16
	name string
}{{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}, {tls.VersionTLS12, "TLS 1.2"}, {tls.VersionTLS13, "TLS 1.3"}}

func versionName(v uint16) string {
	for _, x := range versions {
		if x.v == v {
			return x.name
		}
	}
	return fmt.Sprintf("0x%04x", v)
}

func keyDesc(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA " + strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func toCert(c *x509.Certificate, now time.Time) Cert {
	return Cert{
		Subject: c.Subject.CommonName, Issuer: firstNonEmpty(c.Issuer.CommonName, strings.Join(c.Issuer.Organization, ", ")),
		SANs: c.DNSNames, NotBefore: c.NotBefore, NotAfter: c.NotAfter, DaysLeft: int(c.NotAfter.Sub(now).Hours() / 24),
		Key: keyDesc(c), SigAlg: c.SignatureAlgorithm.String(), Serial: c.SerialNumber.Text(16),
		SelfSign: c.Subject.String() == c.Issuer.String(),
	}
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// SplitTarget accepts host, host:port, or a url and returns host and port.
func SplitTarget(t string) (string, string) {
	t = strings.TrimSpace(t)
	for _, p := range []string{"https://", "http://"} {
		t = strings.TrimPrefix(t, p)
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if h, p, err := net.SplitHostPort(t); err == nil {
		return h, p
	}
	return strings.Trim(t, "[]"), "443"
}

type Options struct {
	Timeout  time.Duration
	Roots    *x509.CertPool
	SkipHTTP bool
	Now      func() time.Time
}

func dial(host, port string, cfg *tls.Config, to time.Duration) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: to}
	return tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, port), cfg)
}

func Inspect(target string, o Options) Report {
	host, port := SplitTarget(target)
	r := Report{Target: net.JoinHostPort(host, port), Notes: []string{}, Supported: []string{}}
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	sni := host
	if net.ParseIP(host) != nil {
		sni = ""
	}
	base := &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}
	conn, err := dial(host, port, base, o.Timeout)
	if err != nil {
		r.Err = err.Error()
		r.Grade = "F"
		r.Notes = append(r.Notes, "could not complete a tls handshake")
		return r
	}
	st := conn.ConnectionState()
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		r.IP = ra.IP.String()
	}
	conn.Close()
	r.Version, r.Cipher, r.ALPN = versionName(st.Version), tls.CipherSuiteName(st.CipherSuite), st.NegotiatedProtocol
	for _, c := range st.PeerCertificates {
		r.Chain = append(r.Chain, toCert(c, now))
	}
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, verr := leaf.Verify(x509.VerifyOptions{Roots: o.Roots, Intermediates: inter, CurrentTime: now})
		r.Trusted = verr == nil
		if verr != nil {
			r.TrustErr = verr.Error()
		}
		r.NameOK = sni == "" || leaf.VerifyHostname(host) == nil
	}
	for _, v := range versions {
		cfg := base.Clone()
		cfg.MinVersion, cfg.MaxVersion = v.v, v.v
		if c, err := dial(host, port, cfg, o.Timeout); err == nil {
			r.Supported = append(r.Supported, v.name)
			c.Close()
		}
	}
	if !o.SkipHTTP {
		r.HSTS, r.HSTSAge = hsts(host, port, o.Timeout, o.Roots)
		if port == "443" {
			r.Redirect = httpRedirect(host, o.Timeout)
		}
	}
	r.Grade, r.Notes = Grade(r)
	return r
}

func hsts(host, port string, to time.Duration, roots *x509.CertPool) (string, int) {
	cl := &http.Client{Timeout: to, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "HEAD", "https://"+net.JoinHostPort(host, port)+"/", nil)
	req.Header.Set("User-Agent", "tls-lens/"+version)
	res, err := cl.Do(req)
	if err != nil {
		return "", 0
	}
	res.Body.Close()
	h := res.Header.Get("Strict-Transport-Security")
	return h, ParseMaxAge(h)
}

func ParseMaxAge(h string) int {
	for _, part := range strings.Split(h, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(kv[0], "max-age") {
			n, _ := strconv.Atoi(strings.Trim(kv[1], `"`))
			return n
		}
	}
	return 0
}

func httpRedirect(host string, to time.Duration) string {
	cl := &http.Client{Timeout: to, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Get("http://" + host + "/")
	if err != nil {
		return ""
	}
	res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return res.Header.Get("Location")
	}
	return "none"
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Grade scores a report: F for broken trust, then caps for old protocols, weak keys and missing hsts.
func Grade(r Report) (string, []string) {
	notes := []string{}
	if r.Err != "" {
		return "F", append(notes, "no tls handshake")
	}
	score := 100
	if len(r.Chain) == 0 {
		return "F", append(notes, "no certificate sent")
	}
	leaf := r.Chain[0]
	if leaf.DaysLeft < 0 {
		return "F", append(notes, "certificate expired")
	}
	if !r.Trusted {
		notes = append(notes, "certificate not trusted: "+shortErr(r.TrustErr))
		return "T", notes
	}
	if !r.NameOK {
		return "F", append(notes, "certificate does not match the hostname")
	}
	if leaf.DaysLeft < 14 {
		score -= 15
		notes = append(notes, fmt.Sprintf("certificate expires in %d days", leaf.DaysLeft))
	}
	if has(r.Supported, "TLS 1.0") || has(r.Supported, "TLS 1.1") {
		score -= 25
		notes = append(notes, "still accepts tls 1.0/1.1")
	}
	if !has(r.Supported, "TLS 1.3") {
		score -= 10
		notes = append(notes, "no tls 1.3")
	}
	if strings.HasPrefix(leaf.Key, "RSA ") {
		if bits, _ := strconv.Atoi(strings.TrimPrefix(leaf.Key, "RSA ")); bits < 2048 {
			score -= 30
			notes = append(notes, "rsa key under 2048 bits")
		}
	}
	if strings.Contains(strings.ToLower(leaf.SigAlg), "sha1") || strings.Contains(strings.ToLower(leaf.SigAlg), "md5") {
		score -= 30
		notes = append(notes, "weak certificate signature")
	}
	if r.HSTSAge == 0 {
		score -= 10
		notes = append(notes, "no hsts header")
	} else if r.HSTSAge < 15552000 {
		score -= 5
		notes = append(notes, "hsts max-age under 6 months")
	}
	if r.Redirect == "none" {
		score -= 5
		notes = append(notes, "plain http does not redirect to https")
	}
	switch {
	case score >= 100 && r.HSTSAge >= 15552000:
		return "A+", notes
	case score >= 90:
		return "A", notes
	case score >= 75:
		return "B", notes
	case score >= 60:
		return "C", notes
	}
	return "D", notes
}

func shortErr(e string) string {
	if i := strings.Index(e, ": "); i > 0 && strings.HasPrefix(e, "x509") {
		return e[i+2:]
	}
	return e
}
