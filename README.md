# parallax

Gno v1.8's Interrealm-v2 model replaces ambient caller state with explicit `cur realm` capability tokens and `#`-delimited sub-realm paths. Passing `realm` into an interface, skipping `rlm.IsCurrent()`, or matching sub-realms with a bare string prefix lets untrusted code spoof callers or drain balances. Parallax catches seven classes of these bugs statically (`internal/analyzer`) and enforces runtime caller, sub-realm, solvency, and session-key checks through `gno.land/p/nym-parallax804/guard`. The same pure-stdlib Go AST and SHA-256 package compiles into the CLI, the MCP `stdio` server alongside `gnomcp`, and the browser WASM workbench (`web/parallax.wasm`), matching live packages against on-chain `SHA-256` attestations in `gno.land/r/nym-parallax804/parallax`.

Web workbench: https://dev-shiki.github.io/parallax/
On-chain attestation registry: https://onyx.testnets.gno.land/r/nym-parallax804/parallax
Runtime capability guard package: https://onyx.testnets.gno.land/p/nym-parallax804/guard

## Architecture

Parallax shares one deterministic analysis and hashing core across local, agentic, browser, and on-chain workflows:

- `internal/analyzer` parses `.gno` source files with Go's standard `go/parser` and `go/ast` in two passes (indexing package-wide no-anchor receiver types in pass 1, then evaluating all 7 Interrealm-v2 rules in pass 2) and computes an OS-independent `parallax-gno-v1` `SHA-256` digest over sorted non-test `.gno` files with normalized LF line endings.
- `cmd/parallax` compiles the CLI scanner (`-dir`, `-pkg`, `-json`, `-exit-zero`, `-attest-cmd`) and the JSON-RPC 2.0 `stdio` MCP server (`-mcp`) into one pure-stdlib binary.
- `cmd/parallax-wasm` compiles `internal/analyzer` to `GOOS=js GOARCH=wasm` (`web/parallax.wasm`), exposing `__parallaxAnalyzeJSON` and `__parallaxWasmReady` to the browser workbench (`web/index.html`) for sub-2ms inline exploit testing and cryptographic `GetLatestAudit` verification against live `onyx-1` packages.
- `p/guard` (`gno.land/p/nym-parallax804/guard`) enforces `rlm.IsCurrent()` caller checks, `#`-anchored sub-realm authorization, `banker` coin-conservation snapshots, `runtime.GetSessionInfo()` rolling spend windows, and XML-escaped Base64 SVG Call-DAG rendering on-chain.
- `r/parallax` (`gno.land/r/nym-parallax804/parallax`) stores `VERIFIED` and `COMMUNITY` package attestations keyed by `chain.PackageAddress(pkgPath)` and 64-hex `sourceSHA256`, executes live runtime defense probes (`:trace/1`) and cross-realm solver conservation probes (`:trace/2` across `nym-continuum418/walras` and `nym-hypercycle327/flow`), and renders a compact `< 1,800`-byte `:agent` feed for `gnomcp`.

## Interrealm-v2 vulnerability rules

Pass 1 collects primitive, slice, map, and function receiver types across every `.gno` file in a package so cross-file callback methods cannot evade detection. Pass 2 checks all 7 Gno v1.8 Interrealm-v2 rules:

| Rule ID | Severity | Pattern Caught | Remediation |
|---|---|---|---|
| `CLASS-1AB-CUR-DISCLOSURE` | CRITICAL | Interface method declares a `realm` parameter (`cur`-disclosure to untrusted implementations) | Pass value structs into interfaces and keep `cur realm` inside concrete realm functions |
| `CLASS-2-DESIGNATION-FORGERY` | HIGH | Exported crossing function (`cur realm, ...`) accepts `caller`, `sender`, or `callerAddr` parameter | Derive caller identity from `cur.Previous().Address()` or `guard.VerifyLiveCaller(0, cur)` |
| `CLASS-2-MISSING-ISCURRENT` | CRITICAL | Non-first `rlm realm` parameter reads `.Address()`, `.PkgPath()`, or `.Previous()` without `rlm.IsCurrent()` | Call `guard.VerifyLiveCaller(0, rlm)` or check `if !rlm.IsCurrent() { panic(...) }` before reading identity |
| `CLASS-3-SEAL-EMBED-BYPASS` | HIGH | Interface relies on an unexported zero-arg marker method (bypassable via struct embedding in Gno) | Replace marker methods with a concrete `switch v.(type)` type allowlist |
| `APPLY-CLASS-NO-ANCHOR` | HIGH | Exported method on a primitive, slice, map, or func type invokes a callback parameter (Interrealm-v2 sec 4.4) | Wrap state in a `struct` receiver so Borrow Rule #2 anchors `m.Realm` |
| `SEC-5.5-SUBREALM-PREFIX` | HIGH | `strings.HasPrefix(pkgPath, host)` without a `"#"` delimiter (matches sibling package paths) | Check `guard.IsHostOrSubRealm(pkgPath, host)` (`pkgPath == host \|\| strings.HasPrefix(pkgPath, host+"#")`) |
| `LEGACY-STD-IMPORT` | MEDIUM | Deprecated `import "std"` | Import Gno v1.8 `"chain"`, `"chain/banker"`, and `"chain/runtime"` |

## CLI and WebAssembly workbench

Build the standalone CLI binary and browser WASM module (pure Go 1.22+ standard library, zero external Go module dependencies):

```bash
make build
# Or directly:
go build -trimpath -o parallax ./cmd/parallax
```

Audit local `.gno` directories, scan live `onyx-1` realms via ABCI `vm/qfile`, emit machine-readable JSON reports, or print a ready-to-broadcast `gnokey` attestation command:

```bash
# Audit local Gno v1.8 packages (exits 1 if any rule fires)
./parallax -dir ./p/guard
./parallax -dir ./r/parallax

# Pull live onyx-1 source via vm/qfile, verify 0 findings, and print the RegisterAudit tx command
./parallax -pkg gno.land/r/nym-continuum418/continuum -attest-cmd
./parallax -pkg gno.land/r/nym-hypercycle327/hypercycle -attest-cmd

# Emit structured JSON with files_scanned, source_sha256, and findings
./parallax -pkg gno.land/p/nym-parallax804/guard -json
./parallax -pkg gno.land/r/sys/users -json -exit-zero
```

Serve `web/` over HTTP to run the browser `go/ast` WebAssembly forensic workbench locally (`web/parallax.wasm` and `web/wasm_exec.js` are pre-built and reproducible via `make build-wasm`):

```bash
python3 -m http.server 8080 -d ./web
```

In `web/index.html`, the top Source X-Ray zone switches between live `vm/qfile` package scanning (which computes `source_sha256` in Go WASM and cross-checks `GetLatestAudit(pkg)` via `vm/qeval`) and the 7-Rule Exploit Lab (editable `.gno` buffer with vulnerable presets and `p/guard` fixes). Below it, four ABCI panels inspect historical IAVL `bank/balances` heights, decode `/block_results` events, evaluate `vm/qeval` expressions, and render the live SVG Call-DAG from `r/nym-parallax804/parallax`.

## MCP server and gnomcp workflow

Register `parallax` alongside `gnomcp` in Claude Code (`.mcp.json`), Gemini CLI (`~/.gemini/settings.json`), or Cursor (`.cursor/mcp.json`) so coding agents run static AST checks and verify on-chain `SHA-256` digests before calling `gno_addpkg`, `gno_call`, or `gno_run`:

```json
{
  "mcpServers": {
    "gnomcp": {
      "command": "gnomcp",
      "args": []
    },
    "parallax": {
      "command": "./parallax",
      "args": ["-mcp", "-rpc", "https://rpc.onyx.testnets.gno.land:443"]
    }
  }
}
```

The JSON-RPC 2.0 `stdio` server (`protocolVersion: "2024-11-05"`) exposes three tools (see `skills/parallax/SKILL.md` for the complete pre-flight agent workflow):

- `parallax_scan_source(filename, source)` parses inline `.gno` code before deployment and returns `passed`, `findings_count`, `findings`, and the 64-hex `source_sha256`.
- `parallax_scan_package(pkg_path, rpc?)` pulls all non-test `.gno` files from a deployed package via `vm/qfile`, evaluates cross-file types and all 7 rules, and returns the canonical `source_sha256` to compare against `GetLatestAudit(pkg_path)`.
- `parallax_iavl_balance_history(address, heights, rpc?)` queries `bank/balances/<address>` across historical IAVL block heights (`0` = tip) and computes per-checkpoint `ugnot` deltas.

## Runtime guard API (`gno.land/p/nym-parallax804/guard`)

Import `gno.land/p/nym-parallax804/guard` in realms and pure packages to enforce capability, sub-realm, solvency, session-key, and `Render()` output sanitization checks at runtime:

```go
package guard

// Checks rlm != nil && rlm.IsCurrent() before returning rlm.Previous().Address().
func VerifyLiveCaller(_ int, rlm realm) (address, error)

// Exact match or "#"-anchored sub-realm check (gno-interrealm-v2 sec 5.5).
func IsHostOrSubRealm(pkgPath, host string) bool

// Captures readonly banker balance before an external call and checks post-call delta >= minDelta.
func NewBankSnapshot(addr address, denom string) BankSnapshot
func (s BankSnapshot) AssertMinDelta(minDelta int64) (int64, error)

// Enforces rolling block-window spend caps, expiry, and recipient allowlists over runtime.GetSessionInfo().
func NewSessionWindow(maxSpend, windowBlocks int64, allowed []address) *SessionWindow
func (sw *SessionWindow) Check(recipient address, spend int64) error

// Escapes XML/SVG text and strips Markdown table pipes and newlines from untrusted strings.
func EscapeXML(s string) string
func SanitizeCell(s string) string
func RenderCallDAGSVG(title string, hops []Hop) string
```

## Deployments and attestations on `onyx-1`

Deployer namespace: `@nym-parallax804` (`g18auumhea0zwd6mgath0a4u3ekk9a95al87nlq4`)

Live endpoints:

- Registry home: https://onyx.testnets.gno.land/r/nym-parallax804/parallax
- Runtime defense capability trace (`:trace/1`): https://onyx.testnets.gno.land/r/nym-parallax804/parallax:trace/1
- Cross-realm solver invariant trace (`:trace/2`): https://onyx.testnets.gno.land/r/nym-parallax804/parallax:trace/2
- Compact `gnomcp` agent feed (`:agent`, `< 1,800` bytes): https://onyx.testnets.gno.land/r/nym-parallax804/parallax:agent
- Guard package on `gnoweb`: https://onyx.testnets.gno.land/p/nym-parallax804/guard
- Browser WebAssembly workbench: https://dev-shiki.github.io/parallax/

### On-chain deployments, probes, and cryptographic attestations

| Action | Target / Scope | TargetAddr / Digest | Height | Tx Hash |
|---|---|---|---:|---|
| Register `@nym-parallax804` | `r/sys/users` namespace registration | `g18auumhea0zwd6mgath0a4u3ekk9a95al87nlq4` | 1619683 | `wNEq7JVu2SycnOZYL3l2AoUONS0TFpCCm79R4Lqk5gM=` |
| Deploy `p/guard` | `gno.land/p/nym-parallax804/guard` | Addr `g1jydcl478lfapvf44uaev048c2skr5lacql0ct7`, SHA-256 `00d5270f5581bff89d415e51167bdce12df791f773c4fd7811ba1df18fa9b34c` | 1619966 | `jVSi38FgtHv9w7lr9lWEFf/HPls674yqVKRHWfrEZaY=` |
| Deploy `r/parallax` | `gno.land/r/nym-parallax804/parallax` | SHA-256 `afa1142b5c7019d50eb728c46a0fc946d9d323572aee93ee4ceba07499d0ed3d` | 1620114 | `Cr98EGV2N8wv8NC60A32egGDk2EAkvdH5iWRYLp4Xm4=` |
| `RunLiveDefenseProbe` | `:trace/1` Interrealm-v2 Runtime Defense Probe (`IsCurrent`, `#` anchor, bank delta, `GetSessionInfo`) | `VERIFIED` 4-hop SVG trace | 1620266 | `uUGCuUPViVpVfBrAFeiqNh6tceu9MY9nnEACsdgayMw=` |
| `RunInvariantProbe` | `:trace/2` Cross-Realm Solver & Guard Invariant Probe (`nym-continuum418/walras` + `nym-hypercycle327/flow` + `guard`) | `VERIFIED` 4-hop conservation trace | 1620267 | `79LRkUueN6JrG+QNQvAGr1wpA2pRVSpF2rIr46Hx7sg=` |
| `RegisterAudit` #1 | `gno.land/r/nym-continuum418/continuum` (`VERIFIED`, 0 findings) | Addr `g1mfh6ks7gaqd6faksmsywy783uvxn0a052d0zgu`, SHA-256 `583ab757481175a7dfc11442c07cc4bac8bfd69a6f1e552f6bb6a6aed127b1ab` | 1620268 | `eIDcBexnr0o1vfMVE9bY24y66Yj0DZHDYX4Vl30bYR4=` |
| `RegisterAudit` #2 | `gno.land/r/nym-hypercycle327/hypercycle` (`VERIFIED`, 0 findings) | Addr `g1ejqzd630fmau0uy4ah49nevp0gh47f58n4ghm8`, SHA-256 `02c57e99c3ce247fac34cfa0470986547746694dc4c476938ba805e50291d3ff` | 1620269 | `Sagl4m12mL9XG323hzxRFDCww+SiGMPQcgMs7mb6EzY=` |
| `RegisterAudit` #3 | `gno.land/r/nym-continuum418/arena` (`VERIFIED`, 0 findings) | Addr `g13w0r5l04mprmlpftjzw409zxneym30g85gr4mp`, SHA-256 `48755067e56f3727c62a2713a0d290ac53c4ebae22220a283791bea6ac041e0b` | 1620270 | `byWuaTdJ7oHbY/VTkSCxH3ytRg1+tZ4RqR9WiK0Rt2E=` |
| `RegisterAudit` #4 | `gno.land/p/nym-parallax804/guard` (`VERIFIED`, 0 findings) | Addr `g1jydcl478lfapvf44uaev048c2skr5lacql0ct7`, SHA-256 `00d5270f5581bff89d415e51167bdce12df791f773c4fd7811ba1df18fa9b34c` | 1620271 | `IoSkd2vgGND7z3OORs+fkjEDbSYvqVisFE5/B/GV2KI=` |

### Continuum Vault #1 sub-realm IAVL time-travel trajectory

Querying `bank/balances/g12wkajez90upcur7tnywl9nt7rs4dth8cdxpjqh` across heights `1620228,1620229,1620252,1620262,1620264` (via `web/index.html` or `parallax_iavl_balance_history`) reconstructs exact per-block coin conservation:

| Block Height | Balance (`ugnot`) | Delta (`ugnot`) | Event |
|---:|---:|---:|---|
| 1620228 | 0 | - | Pre-bootstrap sub-realm state |
| 1620229 | 100,000 | +100,000 | Continuum Vault #1 bootstrap deposit |
| 1620252 | 103,707 | +3,707 | Market #1 `ClearBatch` Walrasian settlement |
| 1620262 | 105,707 | +2,000 | Hypercycle multilateral residual settlement |
| 1620264 | 105,712 | +5 | `FlashBridgeCycle` atomic fee accrual |

## Building and running tests

Build the CLI binary, recompile `web/parallax.wasm` + `web/wasm_exec.js`, and run the Go AST, SHA-256 determinism, and MCP JSON-RPC round-trip tests:

```bash
make all
```

Run the Gno v1.8 `p/guard` and `r/parallax` unit tests (fetching the `onyx-1` peer solver packages `nym-continuum418/walras` and `nym-hypercycle327/flow` first):

```bash
export GNOROOT=/path/to/gno-v1.8.0
make gno-test

# Equivalent explicit commands without make:
(cd ./r/parallax && gno mod download -remote-overrides "gno.land=https://rpc.onyx.testnets.gno.land:443")
gno test -v ./p/guard ./r/parallax
```
