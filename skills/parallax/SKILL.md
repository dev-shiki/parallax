---
name: parallax
description: Pre-audit Gno v1.8 packages and realms for Interrealm-v2 vulnerabilities, compute deterministic vm/qfile SHA-256 source digests, verify on-chain source-hash attestations, integrate runtime capability guards, and query historical IAVL coin balances via the Parallax MCP server. Activate this skill before calling gno_addpkg, gno_call, or gno_run with gnomcp, when writing or reviewing .gno code using cur realm, cur.Sub, session keys, or callbacks, or when investigating historical account balances on onyx-1.
---

# Parallax Gno v1.8 Security & Forensic Skill

Parallax pairs a pure-stdlib Go AST & SHA-256 security engine (`internal/analyzer`, shared across CLI, `parallax -mcp`, and Browser `go/ast` WebAssembly) with an on-chain runtime guard package (`gno.land/p/nym-parallax804/guard`) and source-hash attestation registry (`gno.land/r/nym-parallax804/parallax`) alongside `gnomcp` (`gnoverse/gno-mcp`). Use it to block Gno v1.8 Interrealm-v2 vulnerabilities and verify deployed realm integrity before broadcasting transactions on `onyx-1` or mainnet.

## MCP Server Configuration

Register `parallax` next to `gnomcp` in your agent's MCP configuration (`claude_desktop_config.json`, `.cursor/mcp.json`, or Gemini CLI settings):

```json
{
  "mcpServers": {
    "gnomcp": {
      "command": "gnomcp",
      "args": []
    },
    "parallax": {
      "command": "go",
      "args": ["run", "./cmd/parallax", "-mcp", "-rpc", "https://rpc.onyx.testnets.gno.land:443"]
    }
  }
}
```

If you have compiled the binary (`go build -o parallax ./cmd/parallax`), set `"command": "parallax"` and `"args": ["-mcp"]`.

## Mandatory Pre-Flight & Source-Hash Attestation Workflow with `gnomcp`

### 1. Audit Inline Source Before `gno_addpkg` or `gno_run`

Never call `gno_addpkg` or `gno_run` on newly written `.gno` code until `parallax_scan_source` returns `"passed": true` (`findings_count == 0`):

1. Call `parallax_scan_source` with `filename` and `source` for each `.gno` file in the package (returns `findings` and deterministic 64-hex `source_sha256`).
2. If any rule fires, fix the source using the remediation table below and re-run `parallax_scan_source`.
3. Only after `findings_count == 0` across all files, deploy with `gnomcp`'s `gno_addpkg` (deploying `/p/` packages first and waiting for GPAS enablement before deploying `/r/` realms).

### 2. Verify Live Realm Integrity & Source-Hash Attestations Before `gno_call`

Before sending coins or delegating callbacks to a deployed realm via `gno_call`:

1. Run `parallax_scan_package` with `pkg_path` (for example, `"gno.land/r/nym-continuum418/continuum"` or `"gno.land/r/nym-hypercycle327/hypercycle"`). It pulls live `.gno` source via ABCI `vm/qfile`, runs all 7 Go AST rules, and computes the canonical `source_sha256` (`parallax-gno-v1\n` + sorted `baseName\x00normalizedLFSource\x00`).
2. Query the zero-gas on-chain attestation via `gno_eval(path="gno.land/r/nym-parallax804/parallax", expr="GetLatestAudit(\"gno.land/r/nym-continuum418/continuum\")")`, which returns `(id, targetAddr, sourceSHA256, findings, verified, height)` (prioritizing `[VERIFIED]` over `[COMMUNITY]`).
3. Confirm `findings_count == 0` AND that `parallax_scan_package`'s `source_sha256` matches the on-chain `sourceSHA256` and `targetAddr == chain.PackageAddress(pkg_path)`.
4. You can also inspect the compact agent feed (`< 1,800` bytes) via `gno_render(realm="gno.land/r/nym-parallax804/parallax", path="agent")` or `gno_eval(path="gno.land/r/nym-parallax804/parallax", expr="GetRegistryStats()")`.

### 3. Publish On-Chain `sourceSHA256` Attestations

After scanning a clean deployed package (`findings_count == 0`), generate or broadcast its cryptographic source-hash attestation:

- CLI helper: `go run ./cmd/parallax -pkg gno.land/r/nym-continuum418/continuum -attest-cmd` prints the ready-to-run `gnokey maketx call -pkgpath gno.land/r/nym-parallax804/parallax -func RegisterAudit -args <pkgPath> -args <sha256> ...` command.
- Via `gnomcp`: `gno_call(profile="testnet", realm="gno.land/r/nym-parallax804/parallax", func="RegisterAudit", args=["<target_pkg_path>", "<64_char_lowercase_hex_sha256>", "0", "1a,1b,2,3,4,SubRealm,Apply", "<summary>"])`.

### 4. Verify Historical Solvency via IAVL Time-Travel

Note that `vm/qrender` on `onyx-1` ignores historical `height` parameters and always renders tip state. To inspect true historical coin movements across blocks:

1. Call `parallax_iavl_balance_history` with a Bech32 `address` and an ordered `heights` array (include `0` to append the latest tip).
2. Inspect `ugnot` and `delta_ugnot` at each block height to confirm exact conservation across batch clearings, flash loans, or reserve settlements.

## The 7 Gno v1.8 Interrealm-v2 Rules & Fixes

| Rule ID | Severity | Pattern Caught | Canonical Gno v1.8 Fix |
|---|---|---|---|
| `CLASS-1AB-CUR-DISCLOSURE` | CRITICAL | Interface method accepts a `realm` parameter | Pass pure value structs into interfaces; never expose `cur realm` to untrusted implementations |
| `CLASS-2-DESIGNATION-FORGERY` | HIGH | Exported crossing func (`cur realm, ...`) accepts `caller` / `sender` / `callerAddr` param | Derive caller identity strictly from `cur.Previous().Address()` or `guard.VerifyLiveCaller(0, cur)` |
| `CLASS-2-MISSING-ISCURRENT` | CRITICAL | Non-first `rlm realm` param reads `.Address()`, `.PkgPath()`, or `.Previous()` without `rlm.IsCurrent()` | Call `guard.VerifyLiveCaller(0, rlm)` or check `if !rlm.IsCurrent() { panic(...) }` first |
| `CLASS-3-SEAL-EMBED-BYPASS` | HIGH | Unexported zero-arg marker method inside an interface | Replace marker methods (bypassable via struct embedding in Gno) with a concrete `switch v.(type)` allowlist |
| `APPLY-CLASS-NO-ANCHOR` | HIGH | Exported method on primitive, slice, map, or func type invokes a callback parameter (`sec 4.4`) | Wrap state in a struct receiver (object-identity anchor) so Borrow Rule #2 resets `m.Realm` cleanly |
| `SEC-5.5-SUBREALM-PREFIX` | HIGH | `strings.HasPrefix(pkgPath, host)` without `"#"` anchor | Use `guard.IsHostOrSubRealm(pkgPath, host)` (`pkgPath == host \|\| strings.HasPrefix(pkgPath, host+"#")`) |
| `LEGACY-STD-IMPORT` | MEDIUM | `import "std"` | Import Gno v1.8 `"chain"`, `"chain/banker"`, and `"chain/runtime"` |

## On-Chain Guard Primitives (`gno.land/p/nym-parallax804/guard`)

Import `gno.land/p/nym-parallax804/guard` in your realms and packages instead of hand-rolling capability checks:

- `guard.VerifyLiveCaller(0, rlm)` - verifies `rlm != nil && rlm.IsCurrent()` and returns `rlm.Previous().Address()`.
- `guard.IsHostOrSubRealm(pkgPath, host)` - `#`-anchored sub-realm check blocking sibling package prefix collisions.
- `guard.NewBankSnapshot(addr, denom)` / `snap.AssertMinDelta(minDelta)` - post-call coin conservation check over `banker.NewReadonlyBanker()`.
- `guard.NewSessionWindow(maxSpend, windowBlocks, allowed)` / `sw.Check(recipient, spend)` - rolling spend window, expiry check, and `int64`-overflow-safe cap over `runtime.GetSessionInfo()`.
- `guard.EscapeXML(s)` and `guard.SanitizeCell(s)` - safe XML/SVG escaping and Markdown table cell sanitization for `Render()`.
- `guard.RenderCallDAGSVG(title, hops)` - renders a 760px Base64 SVG execution X-Ray compatible with `gnoweb`.

## On-Chain Registry & Invariant Probe (`gno.land/r/nym-parallax804/parallax`)

- Read agent feed (`< 1,800` bytes, includes `sha256=`, no SVG): `gno_render(realm="gno.land/r/nym-parallax804/parallax", path="agent")`.
- Query counts (`0` gas): `gno_eval(path="gno.land/r/nym-parallax804/parallax", expr="GetRegistryStats()")`.
- Query latest package attestation (`0` gas): `gno_eval(path="gno.land/r/nym-parallax804/parallax", expr="GetLatestAudit(\"<target_pkg_path>\")")`.
- Execute cross-project mathematical conservation probe (`gno.land/p/nym-continuum418/walras` + `gno.land/p/nym-hypercycle327/flow` + `guard`): `gno_call(profile="testnet", realm="gno.land/r/nym-parallax804/parallax", func="RunInvariantProbe", args=[])`.
- Publish source-hash attestation: `gno_call(profile="testnet", realm="gno.land/r/nym-parallax804/parallax", func="RegisterAudit", args=["<target_pkg_path>", "<source_sha256>", "<findings_count>", "<classes_passed>", "<summary>"])`.
