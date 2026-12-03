package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

var version = "1.0.0"

const (
	dim   = "\033[2m"
	bold  = "\033[1m"
	green = "\033[32m"
	yel   = "\033[33m"
	red   = "\033[31m"
	reset = "\033[0m"
)

type painter bool

func (p painter) c(code, s string) string {
	if !p {
		return s
	}
	return code + s + reset
}

func gradeColor(g string) string {
	switch g[0] {
	case 'A':
		return green
	case 'B', 'C':
		return yel
	}
	return red
}

func render(r Report, p painter) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n%s > %s   %s\n", p.c(bold, "tls-lens"), r.Target, p.c(bold+gradeColor(r.Grade), r.Grade))
	if r.Err != "" {
		fmt.Fprintf(&b, "  %s\n", p.c(red, r.Err))
		return b.String()
	}
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "  %s%s\n", p.c(dim, fmt.Sprintf("%-10s", k)), v)
		}
	}
	row("ip", r.IP)
	row("protocol", r.Version+"  "+p.c(dim, r.Cipher))
	row("alpn", r.ALPN)
	sup := []string{}
	for _, v := range versions {
		if has(r.Supported, v.name) {
			col := green
			if v.v < 0x0303 {
				col = red
			}
			sup = append(sup, p.c(col, v.name))
		} else {
			sup = append(sup, p.c(dim, v.name))
		}
	}
	row("versions", strings.Join(sup, "  "))
	if len(r.Chain) > 0 {
		l := r.Chain[0]
		trust := p.c(green, "trusted")
		if !r.Trusted {
			trust = p.c(red, "not trusted")
		}
		row("cert", l.Subject+"  "+trust)
		row("issuer", l.Issuer)
		exp := fmt.Sprintf("%s (%d days)", l.NotAfter.Format("2006-01-02"), l.DaysLeft)
		if l.DaysLeft < 14 {
			exp = p.c(red, exp)
		}
		row("expires", exp)
		row("key", l.Key+"  "+p.c(dim, l.SigAlg))
		if n := len(l.SANs); n > 0 {
			s := strings.Join(l.SANs[:min(n, 4)], ", ")
			if n > 4 {
				s += fmt.Sprintf(" +%d more", n-4)
			}
			row("names", s)
		}
		chain := []string{}
		for _, c := range r.Chain {
			chain = append(chain, c.Subject)
		}
		row("chain", strings.Join(chain, p.c(dim, " > ")))
	}
	h := "none"
	if r.HSTS != "" {
		h = r.HSTS
	}
	row("hsts", h)
	row("http", map[string]string{"": "", "none": "no redirect"}[r.Redirect]+strings.TrimPrefix(r.Redirect, "none"))
	if len(r.Notes) > 0 {
		b.WriteString("\n")
		for _, n := range r.Notes {
			fmt.Fprintf(&b, "  %s %s\n", p.c(yel, "!"), n)
		}
	}
	return b.String()
}

func main() {
	jsonOut := flag.Bool("json", false, "print json")
	noColor := flag.Bool("no-color", false, "plain output")
	timeout := flag.Duration("timeout", 8*time.Second, "per connection timeout")
	skipHTTP := flag.Bool("no-http", false, "skip the hsts and http redirect checks")
	showVer := flag.Bool("version", false, "print version")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "tls-lens: inspect and grade a site's tls setup\n\nusage: tls-lens [flags] host[:port] ...")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVer {
		fmt.Println("tls-lens", version)
		return
	}
	targets := flag.Args()
	if len(targets) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	reports := make([]Report, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			reports[i] = Inspect(t, Options{Timeout: *timeout, SkipHTTP: *skipHTTP})
		}(i, t)
	}
	wg.Wait()
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(reports)
		return
	}
	fi, _ := os.Stdout.Stat()
	p := painter(!*noColor && fi.Mode()&os.ModeCharDevice != 0)
	bad := false
	for _, r := range reports {
		fmt.Print(render(r, p))
		if r.Grade == "F" || r.Grade == "T" {
			bad = true
		}
	}
	if bad {
		os.Exit(1)
	}
}
