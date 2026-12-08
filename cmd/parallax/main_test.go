package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dev-shiki/parallax/internal/analyzer"
)

func hasRule(findings []analyzer.Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func TestAllSevenInterrealmV2Rules(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantRule string
	}{
		{
			name: "Class 1a/1b cur-disclosure in interface",
			src: `package p
type BadIface interface {
	Send(rlm realm, amt int64) error
}`,
			wantRule: "CLASS-1AB-CUR-DISCLOSURE",
		},
		{
			name: "Class 2 designation forgery in crossing func",
			src: `package r
func Withdraw(cur realm, caller address, amt int64) {
	_ = caller
}`,
			wantRule: "CLASS-2-DESIGNATION-FORGERY",
		},
		{
			name: "Class 2 missing IsCurrent guard on non-first realm",
			src: `package p
func Spend(_ int, rlm realm) address {
	return rlm.Address()
}`,
			wantRule: "CLASS-2-MISSING-ISCURRENT",
		},
		{
			name: "Class 2 missing IsCurrent on second non-first realm param",
			src: `package p
func Dual(_ int, safeRlm, rawRlm realm) address {
	if !safeRlm.IsCurrent() { panic("bad") }
	return rawRlm.Previous().Address()
}`,
			wantRule: "CLASS-2-MISSING-ISCURRENT",
		},
		{
			name: "Class 3 unexported marker seal bypassable via embedding",
			src: `package p
type Sealed interface {
	isCanonical()
	Run()
}`,
			wantRule: "CLASS-3-SEAL-EMBED-BYPASS",
		},
		{
			name: "Section 5.5 unanchored sub-realm HasPrefix on PkgPath()",
			src: `package r
import "strings"
func Check(cur realm, host string) bool {
	return strings.HasPrefix(cur.Previous().PkgPath(), host)
}`,
			wantRule: "SEC-5.5-SUBREALM-PREFIX",
		},
		{
			name: "Section 5.5 unanchored sub-realm HasPrefix on lowercase pkgPath var",
			src: `package p
import "strings"
func CheckVar(pkgPath, host string) bool {
	return strings.HasPrefix(pkgPath, host)
}`,
			wantRule: "SEC-5.5-SUBREALM-PREFIX",
		},
		{
			name: "Legacy std import",
			src: `package r
import "std"
func X() { _ = std.ChainHeight() }`,
			wantRule: "LEGACY-STD-IMPORT",
		},
		{
			name: "Section 4.4 Apply-Class no-anchor callback laundering",
			src: `package p
type Mutator int
func (m Mutator) Apply(fn func()) {
	fn()
}`,
			wantRule: "APPLY-CLASS-NO-ANCHOR",
		},
	}

	for _, tc := range cases {
		findings := analyzer.AnalyzeSource(tc.name+".gno", tc.src)
		if !hasRule(findings, tc.wantRule) {
			t.Errorf("%s: expected rule %s, got %+v", tc.name, tc.wantRule, findings)
		}
	}
}

func TestCrossFileNoAnchorAndSyntaxErrorDetection(t *testing.T) {
	units := []analyzer.SourceUnit{
		{Name: "pkg/types.gno", Src: "package p\ntype SliceBox []string\n"},
		{Name: "pkg/ops.gno", Src: "package p\nfunc (s SliceBox) Each(cb func()) { cb() }\n"},
	}
	findings, err := analyzer.AnalyzeFiles(units)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if !hasRule(findings, "APPLY-CLASS-NO-ANCHOR") {
		t.Fatalf("expected cross-file APPLY-CLASS-NO-ANCHOR finding, got %+v", findings)
	}

	if _, err := analyzer.AnalyzeFiles([]analyzer.SourceUnit{{Name: "broken.gno", Src: "package p\nfunc ("}}); err == nil {
		t.Fatalf("expected explicit syntax error for malformed .gno file")
	}

	if _, err := loadLocalDir("./definitely-missing-directory-xyz"); err == nil {
		t.Fatalf("expected error for missing directory")
	}
}

func TestCleanGnoV18CodeHasZeroFindings(t *testing.T) {
	clean := `package p
import "strings"
type SafeVault struct{ owner address }
func (v *SafeVault) Spend(_ int, rlm realm) address {
	if !rlm.IsCurrent() { panic("spoofed") }
	return rlm.Previous().Address()
}
func IsSub(pkgPath, host string) bool {
	return pkgPath == host || strings.HasPrefix(pkgPath, host+"#")
}
`
	if got := analyzer.AnalyzeSource("clean.gno", clean); len(got) != 0 {
		t.Fatalf("expected 0 findings on clean code, got %+v", got)
	}
}

func TestComputePackageSHA256DeterminismCRLFAndFileOrder(t *testing.T) {
	// 1. Windows CRLF paths & line endings vs ABCI vm/qfile LF paths & line endings,
	//    plus reversed file order and ignored _test.gno / empty units!
	windowsUnits := []analyzer.SourceUnit{
		{Name: `C:\repo\r\parallax\zeta.gno`, Src: "package parallax\r\nfunc Zeta() int {\r\n\treturn 42\r\n}\r\n"},
		{Name: `C:\repo\r\parallax\alpha.gno`, Src: "package parallax\r\nfunc Alpha() string {\r\n\treturn \"ok\"\r\n}\r\n"},
		{Name: `C:\repo\r\parallax\alpha_test.gno`, Src: "package parallax\r\nimport \"testing\"\r\n"},
		{Name: `C:\repo\r\parallax\empty.gno`, Src: "   \r\n  "},
	}
	abciUnits := []analyzer.SourceUnit{
		{Name: "gno.land/r/nym-parallax804/parallax/alpha.gno", Src: "package parallax\nfunc Alpha() string {\n\treturn \"ok\"\n}\n"},
		{Name: "gno.land/r/nym-parallax804/parallax/zeta.gno", Src: "package parallax\nfunc Zeta() int {\n\treturn 42\n}\n"},
	}

	shaWin := analyzer.ComputePackageSHA256(windowsUnits)
	shaABCI := analyzer.ComputePackageSHA256(abciUnits)

	if len(shaWin) != 64 || shaWin != strings.ToLower(shaWin) {
		t.Fatalf("expected 64-char lowercase hex SHA-256, got %q", shaWin)
	}
	if shaWin != shaABCI {
		t.Fatalf("CRLF / path / file-order SHA-256 mismatch:\nwindows: %s\nabci:    %s", shaWin, shaABCI)
	}

	// Verify exact preimage format: "parallax-gno-v1\n" + baseName + "\x00" + normalizedSrc + "\x00"
	rawPreimage := "parallax-gno-v1\n" +
		"alpha.gno\x00package parallax\nfunc Alpha() string {\n\treturn \"ok\"\n}\n\x00" +
		"zeta.gno\x00package parallax\nfunc Zeta() int {\n\treturn 42\n}\n\x00"
	wantSum := sha256.Sum256([]byte(rawPreimage))
	wantHex := hex.EncodeToString(wantSum[:])
	if shaWin != wantHex {
		t.Fatalf("canonical preimage mismatch:\ngot:  %s\nwant: %s", shaWin, wantHex)
	}

	// Ensure caller's original slice order was not mutated by ComputePackageSHA256.
	if !strings.HasSuffix(windowsUnits[0].Name, "zeta.gno") {
		t.Fatalf("ComputePackageSHA256 mutated caller's slice in-place")
	}
}

func TestMCPStdioServerRoundTripAndCLIAttestCmd(t *testing.T) {
	demoSrc := "package demo\nfunc Ping() string { return \"pong\" }\n"
	wantDemoSHA := analyzer.ComputePackageSHA256([]analyzer.SourceUnit{{Name: "demo.gno", Src: demoSrc}})

	// Mock Gno ABCI server for parallax_scan_package, CLI -pkg -attest-cmd, and parallax_iavl_balance_history.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathParam := strings.Trim(r.URL.Query().Get("path"), `"`)
		dataHex := strings.TrimPrefix(r.URL.Query().Get("data"), "0x")
		dataBytes, _ := hex.DecodeString(dataHex)
		dataStr := string(dataBytes)
		height := r.URL.Query().Get("height")

		encodeData := func(s string) {
			b64 := base64.StdEncoding.EncodeToString([]byte(s))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"response": map[string]any{
						"ResponseBase": map[string]any{"Data": b64},
					},
				},
			})
		}

		switch {
		case pathParam == "vm/qfile" && dataStr == "gno.land/r/nym-parallax804/demo":
			encodeData("demo.gno\n")
		case pathParam == "vm/qfile" && dataStr == "gno.land/r/nym-parallax804/demo/demo.gno":
			encodeData(demoSrc)
		case strings.HasPrefix(pathParam, "bank/balances/"):
			if height == "100" {
				encodeData("100000ugnot")
			} else {
				encodeData("104335ugnot")
			}
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"parallax_scan_source","arguments":{"filename":"vuln.gno","source":"package r\nfunc Drain(cur realm, caller address) { _ = caller }\n"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"parallax_scan_package","arguments":{"pkg_path":"gno.land/r/nym-parallax804/demo","rpc":"` + srv.URL + `"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"parallax_iavl_balance_history","arguments":{"address":"g12wkajez90upcur7tnywl9nt7rs4dth8cdxpjqh","heights":[100,105],"rpc":"` + srv.URL + `"}}}`,
	}

	var inBuf, outBuf bytes.Buffer
	inBuf.WriteString(strings.Join(requests, "\n") + "\n")

	if err := serveMCP(srv.URL, &inBuf, &outBuf); err != nil {
		t.Fatalf("serveMCP failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	// Notification MUST NOT emit a response: 5 requests with IDs -> exactly 5 response lines.
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses (notification suppressed), got %d:\n%s", len(lines), outBuf.String())
	}

	// 1. initialize response
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}

	// 2. tools/list response
	for _, wantTool := range []string{"parallax_scan_package", "parallax_scan_source", "parallax_iavl_balance_history"} {
		if !strings.Contains(lines[1], wantTool) {
			t.Fatalf("tools/list missing %s: %s", wantTool, lines[1])
		}
	}

	decodeToolPayload := func(line string) map[string]any {
		var env struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("unmarshal envelope: %v", err)
		}
		if env.Result.IsError || len(env.Result.Content) == 0 {
			t.Fatalf("unexpected tool error result: %s", line)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(env.Result.Content[0].Text), &payload); err != nil {
			t.Fatalf("unmarshal inner tool JSON: %v", err)
		}
		return payload
	}

	// 3. parallax_scan_source detects CLASS-2-DESIGNATION-FORGERY and emits source_sha256
	p3 := decodeToolPayload(lines[2])
	if p3["passed"] != false || !strings.Contains(lines[2], "CLASS-2-DESIGNATION-FORGERY") {
		t.Fatalf("expected CLASS-2-DESIGNATION-FORGERY in parallax_scan_source response: %s", lines[2])
	}
	if sha3, ok := p3["source_sha256"].(string); !ok || len(sha3) != 64 {
		t.Fatalf("expected 64-hex source_sha256 in parallax_scan_source response: %+v", p3)
	}

	// 4. parallax_scan_package passes clean remote realm and emits exact source_sha256
	p4 := decodeToolPayload(lines[3])
	if p4["passed"] != true || p4["findings_count"] != float64(0) || p4["source_sha256"] != wantDemoSHA {
		t.Fatalf("expected passed=true and sha=%s in parallax_scan_package response: %+v", wantDemoSHA, p4)
	}

	// 5. parallax_iavl_balance_history computes +4335 ugnot delta
	p5 := decodeToolPayload(lines[4])
	snaps, ok := p5["snapshots"].([]any)
	if !ok || len(snaps) != 2 {
		t.Fatalf("expected 2 snapshots in parallax_iavl_balance_history: %+v", p5)
	}
	snap1, _ := snaps[1].(map[string]any)
	if snap1["delta_ugnot"] != float64(4335) {
		t.Fatalf("expected +4335 delta in parallax_iavl_balance_history response: %+v", snap1)
	}

	// 6. CLI human header + -attest-cmd flag verification
	var cliOut, cliErr bytes.Buffer
	code := runCLI([]string{"-pkg", "gno.land/r/nym-parallax804/demo", "-rpc", srv.URL, "-attest-cmd"}, &cliOut, &cliErr)
	if code != 0 {
		t.Fatalf("expected runCLI exit 0, got %d (stderr: %s)", code, cliErr.String())
	}
	outStr := cliOut.String()
	wantHdr := "Parallax Interrealm-v2 Audit | Files: 1 | SHA256: " + wantDemoSHA + " | Findings: 0"
	if !strings.Contains(outStr, wantHdr) {
		t.Fatalf("missing expected CLI header:\ngot:  %s\nwant: %s", outStr, wantHdr)
	}
	wantAttestPrefix := "gnokey maketx call -pkgpath gno.land/r/nym-parallax804/parallax -func RegisterAudit -args gno.land/r/nym-parallax804/demo -args " + wantDemoSHA
	if !strings.Contains(outStr, wantAttestPrefix) {
		t.Fatalf("missing expected -attest-cmd output:\ngot:  %s\nwant: %s", outStr, wantAttestPrefix)
	}

	// 7. CLI -json output includes source_sha256
	cliOut.Reset()
	cliErr.Reset()
	if code := runCLI([]string{"-pkg", "gno.land/r/nym-parallax804/demo", "-rpc", srv.URL, "-json"}, &cliOut, &cliErr); code != 0 {
		t.Fatalf("expected runCLI -json exit 0, got %d", code)
	}
	var jsonReport map[string]any
	if err := json.Unmarshal(cliOut.Bytes(), &jsonReport); err != nil {
		t.Fatalf("unmarshal CLI JSON failed: %v", err)
	}
	if jsonReport["source_sha256"] != wantDemoSHA {
		t.Fatalf("expected CLI JSON source_sha256=%s, got %+v", wantDemoSHA, jsonReport)
	}
}
