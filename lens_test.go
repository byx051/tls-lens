package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSplitTarget(t *testing.T) {
	cases := map[string][2]string{
		"example.com":              {"example.com", "443"},
		"https://example.com/a?b":  {"example.com", "443"},
		"example.com:8443":         {"example.com", "8443"},
		"[2001:db8::1]:443":        {"2001:db8::1", "443"},
		"http://1.2.3.4:9000/path": {"1.2.3.4", "9000"},
	}
	for in, want := range cases {
		h, p := SplitTarget(in)
		if h != want[0] || p != want[1] {
			t.Errorf("%s: got %s %s", in, h, p)
		}
	}
}

func TestParseMaxAge(t *testing.T) {
	if ParseMaxAge(`max-age=31536000; includeSubDomains; preload`) != 31536000 {
		t.Fatal("max-age")
	}
	if ParseMaxAge(`includeSubDomains; MAX-AGE="600"`) != 600 || ParseMaxAge("") != 0 {
		t.Fatal("quoted or empty")
	}
}

func good() Report {
	return Report{Supported: []string{"TLS 1.2", "TLS 1.3"}, Trusted: true, NameOK: true, HSTSAge: 31536000, Redirect: "https://x/",
		Chain: []Cert{{DaysLeft: 80, Key: "ECDSA P-256", SigAlg: "ECDSA-SHA256"}}}
}

func TestGrade(t *testing.T) {
	if g, _ := Grade(good()); g != "A+" {
		t.Fatalf("want A+, got %s", g)
	}
	r := good()
	r.Supported = append(r.Supported, "TLS 1.0")
	r.HSTSAge = 0
	if g, n := Grade(r); g != "C" || len(n) != 2 {
		t.Fatalf("want C, got %s %v", g, n)
	}
	r = good()
	r.Trusted, r.TrustErr = false, "x509: certificate signed by unknown authority"
	if g, n := Grade(r); g != "T" || !strings.Contains(n[0], "unknown authority") {
		t.Fatalf("want T, got %s %v", g, n)
	}
	r = good()
	r.Chain[0].DaysLeft = -1
	if g, _ := Grade(r); g != "F" {
		t.Fatal("expired should be F")
	}
	r = good()
	r.Chain[0].Key = "RSA 1024"
	if g, _ := Grade(r); g != "D" && g != "C" {
		t.Fatalf("weak rsa, got %s", g)
	}
}

func TestInspectLocalServer(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	r := Inspect(srv.URL, Options{Timeout: 3 * time.Second, Roots: pool})
	if r.Err != "" {
		t.Fatal(r.Err)
	}
	if !has(r.Supported, "TLS 1.3") || has(r.Supported, "TLS 1.0") {
		t.Fatalf("versions %v", r.Supported)
	}
	if !r.Trusted || r.HSTSAge != 63072000 || len(r.Chain) == 0 {
		t.Fatalf("report %+v", r)
	}
	out := render(r, false)
	if !strings.Contains(out, "tls-lens > 127.0.0.1") || !strings.Contains(out, "max-age=63072000") {
		t.Fatal(out)
	}
}

func TestInspectClosedPort(t *testing.T) {
	r := Inspect("127.0.0.1:1", Options{Timeout: time.Second, SkipHTTP: true})
	if r.Grade != "F" || r.Err == "" {
		t.Fatalf("%+v", r)
	}
}
