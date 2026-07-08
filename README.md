# Bing Maps API Key Scanner

`bmaps.rb` tests whether a **Bing Maps API key** is live and which billable
services it unlocks. Useful for validating findings during authorized security
testing / bug bounty (keys hardcoded in front-end JS, mobile apps, etc.).

A Bing Maps key is a **single key valid for all services** — no per-API scoping
and no HTTP-referrer restriction — so any leaked valid key means full access to
every billable service (potential billing abuse).

## Requirements

```bash
gem install httparty colorize
```

## Usage

```bash
ruby bmaps.rb <API_KEY>              # or run with no arg to be prompted
ruby bmaps.rb <API_KEY> report.txt   # optional 2nd arg = output file
```

It probes 13 endpoints (geocoding, routes, elevation, static map, traffic,
time zone, etc.) and prints a verdict per service:

- **ACCESSIBLE** – key is live and the service returned data (working PoC link)
- **denied** – key rejected (`InvalidCredentials` / `NotAuthorized`)
- **key valid, endpoint error** – key authenticates but the request failed
  (e.g. deprecated endpoint / bad params) — the link still proves the key is live

Bing detects validity via each response's `authenticationResultCode`, so "key
valid" and "service returned data" are reported separately.

## Output

Results are written to `bmaps_results.txt` (or the file you pass as the 2nd arg),
listing the working PoC links.

> ⚠️ The output file contains the **raw key** in each URL. Redact the key before
> pasting into any report, and never commit the results file.

## Legal

For authorized testing only. Use exclusively against keys you own or are
explicitly permitted to test.

## Inspiration
Quick vibecoded script inspired by https://github.com/z3n70/GapiChecker 
