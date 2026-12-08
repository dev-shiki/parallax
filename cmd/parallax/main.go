package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dev-shiki/parallax/internal/analyzer"
)

const (
	defaultRPC          = "https://rpc.onyx.testnets.gno.land:443"
	parallaxRegistryPkg = "gno.land/r/nym-parallax804/parallax"
	maxRPCBodySize      = 4 << 20 // 4 MiB cap on RPC responses
	mcpProtocolVer      = "2024-11-05"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

func abciQuery(rpc, path, data string) (string, error) {
	return abciQueryAtHeight(rpc, path, data, 0)
}

func abciQueryAtHeight(rpc, path, data string, height int64) (string, error) {
	if strings.TrimSpace(rpc) == "" {
		return "", errors.New("empty RPC endpoint")
	}
	u := fmt.Sprintf("%s/abci_query?path=%s", strings.TrimRight(rpc, "/"), url.QueryEscape(`"`+path+`"`))
	if data != "" {
		u += "&data=0x" + hex.EncodeToString([]byte(data))
	}
	if height > 0 {
		u += fmt.Sprintf("&height=%d", height)
	}

	resp, err := httpClient.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCBodySize))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, rpc)
	}

	var out struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    any    `json:"data"`
		} `json:"error"`
		Result struct {
			Response struct {
				ResponseBase struct {
					Error any    `json:"Error"`
					Data  string `json:"Data"`
					Log   string `json:"Log"`
				} `json:"ResponseBase"`
			} `json:"response"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("decode rpc response: %w", err)
	}
	if out.Error != nil {
		return "", fmt.Errorf("rpc error %d: %s (%v)", out.Error.Code, out.Error.Message, out.Error.Data)
	}
	rb := out.Result.Response.ResponseBase
	if rb.Error != nil {
		if rb.Log != "" {
			return "", fmt.Errorf("abci error: %s", rb.Log)
		}
		return "", fmt.Errorf("abci error: %v", rb.Error)
	}
	if rb.Data == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(rb.Data)
	if err != nil {
		return "", fmt.Errorf("decode base64 data: %w", err)
	}
	return string(raw), nil
}

func loadLocalDir(target string) ([]analyzer.SourceUnit, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if !strings.HasSuffix(target, ".gno") {
			return nil, fmt.Errorf("%s is not a .gno file or directory", target)
		}
		b, err := os.ReadFile(target)
		if err != nil {
			return nil, err
		}
		return []analyzer.SourceUnit{{Name: target, Src: string(b)}}, nil
	}

	var units []analyzer.SourceUnit
	err = filepath.Walk(target, func(p string, fi os.FileInfo, werr error) error {
		if werr != nil {
			return werr
		}
		if fi.IsDir() || !strings.HasSuffix(p, ".gno") || strings.HasSuffix(p, "_test.gno") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		units = append(units, analyzer.SourceUnit{Name: p, Src: string(b)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(units) == 0 {
		return nil, fmt.Errorf("no non-test .gno files found in %s", target)
	}
	return units, nil
}

func scanRemotePackage(rpc, pkgPath string) ([]analyzer.SourceUnit, []analyzer.Finding, error) {
	pkgPath = strings.TrimRight(strings.TrimSpace(pkgPath), "/")
	if pkgPath == "" {
		return nil, nil, errors.New("pkg_path is required")
	}
	listing, err := abciQuery(rpc, "vm/qfile", pkgPath)
	if err != nil {
		return nil, nil, fmt.Errorf("vm/qfile %s: %w", pkgPath, err)
	}
	if strings.TrimSpace(listing) == "" {
		return nil, nil, fmt.Errorf("vm/qfile %s returned empty file list", pkgPath)
	}

	var units []analyzer.SourceUnit
	for _, fname := range strings.Split(strings.TrimSpace(listing), "\n") {
		fname = strings.TrimSpace(fname)
		if !strings.HasSuffix(fname, ".gno") || strings.HasSuffix(fname, "_test.gno") {
			continue
		}
		fullPath := pkgPath + "/" + fname
		src, serr := abciQuery(rpc, "vm/qfile", fullPath)
		if serr != nil {
			return nil, nil, fmt.Errorf("vm/qfile %s: %w", fullPath, serr)
		}
		if strings.TrimSpace(src) == "" {
			return nil, nil, fmt.Errorf("vm/qfile %s returned empty source", fullPath)
		}
		units = append(units, analyzer.SourceUnit{Name: fullPath, Src: src})
	}
	if len(units) == 0 {
		return nil, nil, fmt.Errorf("no .gno files found in %s", pkgPath)
	}

	findings, err := analyzer.AnalyzeFiles(units)
	if err != nil {
		return nil, nil, err
	}
	return units, findings, nil
}

func formatAttestCmd(pkgPath, sha256, rpc string) string {
	pkgPath = strings.TrimRight(strings.TrimSpace(pkgPath), "/")
	if strings.TrimSpace(rpc) == "" {
		rpc = defaultRPC
	}
	return fmt.Sprintf(
		`gnokey maketx call -pkgpath %s -func RegisterAudit -args %s -args %s -args 0 -args "1a,1b,2,3,4,SubRealm,Apply" -args "Zero Interrealm-v2 findings; vm/qfile SHA-256 verified" -gas-fee 1000000ugnot -gas-wanted 5000000 -broadcast -chainid onyx-1 -remote %s <KEY_NAME>`,
		parallaxRegistryPkg, pkgPath, sha256, rpc,
	)
}

// --- Native Model Context Protocol (MCP 2024-11-05) JSON-RPC 2.0 Server ---

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolResult struct {
	Content []mcpContent `json:"content"`
	IsError bool         `json:"isError,omitempty"`
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func runMCPServer(rpcDefault string) error {
	return serveMCP(rpcDefault, os.Stdin, os.Stdout)
}

func serveMCP(rpcDefault string, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 8<<20)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req mcpRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = writeMCPResponse(out, json.RawMessage("null"), nil, &mcpError{Code: -32700, Message: "Parse error"})
			continue
		}

		// JSON-RPC notifications omit `id` and MUST NOT receive a response frame.
		isNotification := len(req.ID) == 0

		switch req.Method {
		case "notifications/initialized", "notifications/cancelled":
			continue

		case "initialize":
			if isNotification {
				continue
			}
			_ = writeMCPResponse(out, req.ID, map[string]any{
				"protocolVersion": mcpProtocolVer,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "parallax-mcp",
					"version": "1.1.0",
				},
			}, nil)

		case "ping":
			if isNotification {
				continue
			}
			_ = writeMCPResponse(out, req.ID, map[string]any{}, nil)

		case "tools/list":
			if isNotification {
				continue
			}
			_ = writeMCPResponse(out, req.ID, map[string]any{
				"tools": mcpToolDefinitions(),
			}, nil)

		case "tools/call":
			if isNotification {
				continue
			}
			res, rpcErr := handleMCPToolCall(rpcDefault, req.Params)
			_ = writeMCPResponse(out, req.ID, res, rpcErr)

		default:
			if !isNotification {
				_ = writeMCPResponse(out, req.ID, nil, &mcpError{
					Code:    -32601,
					Message: "Method not found: " + req.Method,
				})
			}
		}
	}
	return scanner.Err()
}

func writeMCPResponse(out io.Writer, id json.RawMessage, result any, rpcErr *mcpError) error {
	resp := mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
		Error:   rpcErr,
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", b)
	return err
}

func mcpToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "parallax_scan_package",
			"description": "Pull live .gno files from a deployed Gno package or realm via ABCI vm/qfile, compute deterministic source_sha256, and run Parallax's 7-rule Go AST Interrealm-v2 analyzer.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pkg_path": map[string]any{
						"type":        "string",
						"description": "Full Gno package path (e.g. gno.land/r/nym-continuum418/continuum)",
					},
					"rpc": map[string]any{
						"type":        "string",
						"description": "Optional Gno RPC endpoint URL (defaults to onyx-1)",
					},
				},
				"required": []string{"pkg_path"},
			},
		},
		{
			"name":        "parallax_scan_source",
			"description": "Run Parallax's 7-rule Go AST Interrealm-v2 static analyzer and compute deterministic source_sha256 on inline .gno source code BEFORE deploying via gno_addpkg or running via gno_run.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"filename": map[string]any{
						"type":        "string",
						"description": "Filename for diagnostic line reporting and SHA-256 hashing (e.g. vault.gno)",
					},
					"source": map[string]any{
						"type":        "string",
						"description": "Complete .gno file source code to audit",
					},
				},
				"required": []string{"filename", "source"},
			},
		},
		{
			"name":        "parallax_iavl_balance_history",
			"description": "Query historical bank/balances/<address> snapshots and ugnot deltas across IAVL block heights (0 = latest tip).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"address": map[string]any{
						"type":        "string",
						"description": "Bech32 Gno address (g1...)",
					},
					"heights": map[string]any{
						"type":        "array",
						"description": "Block heights to sample in order (use 0 for latest tip)",
						"items":       map[string]any{"type": "integer"},
					},
					"rpc": map[string]any{
						"type":        "string",
						"description": "Optional Gno RPC endpoint URL (defaults to onyx-1)",
					},
				},
				"required": []string{"address", "heights"},
			},
		},
	}
}

func handleMCPToolCall(rpcDefault string, rawParams json.RawMessage) (any, *mcpError) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &call); err != nil {
		return nil, &mcpError{Code: -32602, Message: "Invalid tool call params"}
	}

	switch call.Name {
	case "parallax_scan_package":
		var args struct {
			PkgPath string `json:"pkg_path"`
			RPC     string `json:"rpc"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil || strings.TrimSpace(args.PkgPath) == "" {
			return toolErrResult("pkg_path string argument is required"), nil
		}
		rpc := args.RPC
		if strings.TrimSpace(rpc) == "" {
			rpc = rpcDefault
		}
		units, findings, err := scanRemotePackage(rpc, args.PkgPath)
		if err != nil {
			return toolErrResult(err.Error()), nil
		}
		sha := analyzer.ComputePackageSHA256(units)
		return toolJSONResult(map[string]any{
			"package":        args.PkgPath,
			"files_scanned":  len(units),
			"source_sha256":  sha,
			"passed":         len(findings) == 0,
			"findings_count": len(findings),
			"findings":       findings,
		}), nil

	case "parallax_scan_source":
		var args struct {
			Filename string `json:"filename"`
			Source   string `json:"source"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil || strings.TrimSpace(args.Source) == "" {
			return toolErrResult("filename and non-empty source arguments are required"), nil
		}
		fname := strings.TrimSpace(args.Filename)
		if fname == "" {
			fname = "inline.gno"
		}
		units := []analyzer.SourceUnit{{Name: fname, Src: args.Source}}
		findings, err := analyzer.AnalyzeFiles(units)
		if err != nil {
			return toolErrResult(err.Error()), nil
		}
		sha := analyzer.ComputePackageSHA256(units)
		return toolJSONResult(map[string]any{
			"file":           fname,
			"source_sha256":  sha,
			"passed":         len(findings) == 0,
			"findings_count": len(findings),
			"findings":       findings,
		}), nil

	case "parallax_iavl_balance_history":
		var args struct {
			Address string  `json:"address"`
			Heights []int64 `json:"heights"`
			RPC     string  `json:"rpc"`
		}
		if err := json.Unmarshal(call.Arguments, &args); err != nil || strings.TrimSpace(args.Address) == "" || len(args.Heights) == 0 {
			return toolErrResult("address and non-empty heights array are required"), nil
		}
		if len(args.Heights) > 64 {
			return toolErrResult("heights array exceeds maximum of 64 checkpoints"), nil
		}
		rpc := args.RPC
		if strings.TrimSpace(rpc) == "" {
			rpc = rpcDefault
		}
		addr := strings.TrimSpace(args.Address)
		type heightSnap struct {
			Height     int64  `json:"height"`
			Label      string `json:"label"`
			Raw        string `json:"raw"`
			Ugnot      int64  `json:"ugnot"`
			DeltaUgnot int64  `json:"delta_ugnot"`
		}
		snaps := make([]heightSnap, 0, len(args.Heights))
		var prev int64
		hasPrev := false
		for _, h := range args.Heights {
			if h < 0 {
				return toolErrResult("height must be >= 0 (0 = latest tip)"), nil
			}
			raw, err := abciQueryAtHeight(rpc, "bank/balances/"+addr, "", h)
			if err != nil {
				return toolErrResult(fmt.Sprintf("height %d: %v", h, err)), nil
			}
			val := parseUgnotCoin(raw)
			var delta int64
			if hasPrev {
				delta = val - prev
			}
			prev = val
			hasPrev = true
			lbl := strconv.FormatInt(h, 10)
			if h == 0 {
				lbl = "latest"
			}
			snaps = append(snaps, heightSnap{
				Height:     h,
				Label:      lbl,
				Raw:        strings.TrimSpace(raw),
				Ugnot:      val,
				DeltaUgnot: delta,
			})
		}
		return toolJSONResult(map[string]any{
			"address":   addr,
			"rpc":       rpc,
			"snapshots": snaps,
		}), nil

	default:
		return nil, &mcpError{Code: -32602, Message: "Unknown tool: " + call.Name}
	}
}

func parseUgnotCoin(raw string) int64 {
	for _, part := range strings.Split(strings.TrimSpace(raw), ",") {
		part = strings.TrimSpace(part)
		if strings.HasSuffix(part, "ugnot") {
			numStr := strings.TrimSuffix(part, "ugnot")
			if v, err := strconv.ParseInt(numStr, 10, 64); err == nil {
				return v
			}
		}
	}
	return 0
}

func toolErrResult(msg string) mcpToolResult {
	return mcpToolResult{
		Content: []mcpContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func toolJSONResult(v any) mcpToolResult {
	b, _ := json.MarshalIndent(v, "", "  ")
	return mcpToolResult{
		Content: []mcpContent{{Type: "text", Text: string(b)}},
	}
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("parallax", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dirFlag := fs.String("dir", "", "Local directory or .gno file to audit")
	pkgFlag := fs.String("pkg", "", "Live onyx-1 package path to pull via vm/qfile (e.g. gno.land/r/...)")
	rpcFlag := fs.String("rpc", defaultRPC, "Gno RPC endpoint")
	jsonOut := fs.Bool("json", false, "Emit JSON report")
	exitZero := fs.Bool("exit-zero", false, "Exit 0 even when findings are present (report-only mode)")
	attestCmd := fs.Bool("attest-cmd", false, "Print ready-to-run gnokey RegisterAudit command when -pkg passes with 0 findings")
	mcpFlag := fs.Bool("mcp", false, "Run Model Context Protocol (2024-11-05) JSON-RPC 2.0 server over stdio")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *mcpFlag {
		if err := runMCPServer(*rpcFlag); err != nil {
			fmt.Fprintf(stderr, "parallax mcp error: %v\n", err)
			return 1
		}
		return 0
	}

	var units []analyzer.SourceUnit
	var all []analyzer.Finding
	var err error

	switch {
	case *dirFlag != "":
		units, err = loadLocalDir(*dirFlag)
		if err != nil {
			fmt.Fprintf(stderr, "dir error: %v\n", err)
			return 1
		}
		all, err = analyzer.AnalyzeFiles(units)
		if err != nil {
			fmt.Fprintf(stderr, "parse error: %v\n", err)
			return 1
		}

	case *pkgFlag != "":
		units, all, err = scanRemotePackage(*rpcFlag, *pkgFlag)
		if err != nil {
			fmt.Fprintf(stderr, "pkg scan error: %v\n", err)
			return 1
		}

	default:
		fmt.Fprintln(stderr, "Usage: parallax -dir <path> | -pkg <gno.land/...> | -mcp [-rpc <url>] [-json] [-exit-zero] [-attest-cmd]")
		return 2
	}

	if all == nil {
		all = []analyzer.Finding{}
	}

	sha := analyzer.ComputePackageSHA256(units)
	var attestLine string
	if *attestCmd && *pkgFlag != "" && len(all) == 0 {
		attestLine = formatAttestCmd(*pkgFlag, sha, *rpcFlag)
	}

	if *jsonOut {
		report := map[string]any{
			"files_scanned": len(units),
			"source_sha256": sha,
			"findings":      all,
		}
		if attestLine != "" {
			report["attest_cmd"] = attestLine
		}
		enc, _ := json.MarshalIndent(report, "", "  ")
		fmt.Fprintln(stdout, string(enc))
	} else {
		fmt.Fprintf(stdout, "Parallax Interrealm-v2 Audit | Files: %d | SHA256: %s | Findings: %d\n", len(units), sha, len(all))
		for _, f := range all {
			fmt.Fprintf(stdout, "[%s] %s (%s:%d): %s\n", f.Severity, f.Rule, f.File, f.Line, f.Detail)
		}
		if attestLine != "" {
			fmt.Fprintln(stdout, attestLine)
		}
	}

	if len(all) > 0 && !*exitZero {
		return 1
	}
	return 0
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}
