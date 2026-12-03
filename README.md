# tls-lens

<p>
  <a href="https://github.com/byx051/tls-lens/releases"><img src="https://img.shields.io/github/v/release/byx051/tls-lens?style=flat-square&labelColor=000&color=222&label=release" alt="release"></a>
  <a href="https://github.com/byx051/tls-lens/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/byx051/tls-lens/ci.yml?style=flat-square&labelColor=000&label=tests" alt="tests"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/byx051/tls-lens?style=flat-square&labelColor=000&color=222" alt="go">
  <img src="https://img.shields.io/badge/dependencies-0-222?style=flat-square&labelColor=000" alt="zero dependencies">
  <img src="https://img.shields.io/github/license/byx051/tls-lens?style=flat-square&labelColor=000&color=222" alt="license">
</p>

check a site's tls setup from the terminal and get a grade. tls-lens shows the certificate, chain, key, expiry, every tls version the server still accepts, hsts and whether http redirects to https, then flags whatever is wrong. single static binary, written in go with only the standard library.

## install

grab a binary for linux, macos or windows from [releases](https://github.com/byx051/tls-lens/releases), or with go:

```bash
go install github.com/byx051/tls-lens@latest
```

## use

```
$ tls-lens shop.example

tls-lens > shop.example   B
  ip        203.0.113.10
  protocol  TLS 1.3  TLS_AES_128_GCM_SHA256
  versions  TLS 1.1  TLS 1.2  TLS 1.3
  cert      shop.example  trusted
  issuer    R11
  expires   2027-01-19 (47 days)
  key       ECDSA 256  ECDSA-SHA256
  names     shop.example, www.shop.example
  chain     shop.example > R11
  hsts      max-age=31536000
  redirect  http -> https

  ! still accepts tls 1.0/1.1
```

several hosts at once run in parallel. ports work too: `tls-lens mail.example:993 example.org`.

| flag | |
| --- | --- |
| `-json` | machine readable output |
| `-timeout 8s` | per connection timeout |
| `-no-http` | skip the hsts and redirect checks |
| `-no-color` | plain output |

exit code is 1 when any host grades F or T, so it works as a ci or cron check.

## grades

every host starts at 100 and loses points for what is wrong.

| problem | points |
| --- | --- |
| accepts tls 1.0 or 1.1 | -25 |
| rsa key under 2048 bits, or a sha1 / md5 signature | -30 each |
| expires within 14 days | -15 |
| no tls 1.3 | -10 |
| no hsts, or hsts under 6 months | -10 / -5 |
| http does not redirect to https | -5 |

100 with a long hsts max-age is A+, 90 and up is A, 75 B, 60 C, below that D. an untrusted certificate is T, and an expired certificate, wrong hostname or failed handshake is F.

## license

mit
