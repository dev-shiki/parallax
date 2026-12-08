//go:build js && wasm

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"syscall/js"

	"github.com/dev-shiki/parallax/internal/analyzer"
)

type wasmResponse struct {
	Engine        string             `json:"engine"`
	Passed        bool               `json:"passed"`
	FindingsCount int                `json:"findings_count"`
	SourceSHA256  string             `json:"source_sha256"`
	Findings      []analyzer.Finding `json:"findings"`
	Error         string             `json:"error"`
}

func marshalResponse(resp wasmResponse) string {
	if resp.Findings == nil {
		resp.Findings = []analyzer.Finding{}
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return `{"engine":"go/ast-wasm","passed":false,"findings_count":0,"source_sha256":"","findings":[],"error":"failed to marshal wasm response"}`
	}
	return string(b)
}

func analyzeJSON(_ js.Value, args []js.Value) (ret any) {
	defer func() {
		if r := recover(); r != nil {
			ret = marshalResponse(wasmResponse{
				Engine:   "go/ast-wasm",
				Passed:   false,
				Findings: []analyzer.Finding{},
				Error:    fmt.Sprintf("wasm panic: %v", r),
			})
		}
	}()

	if len(args) == 0 || args[0].Type() != js.TypeString {
		return marshalResponse(wasmResponse{
			Engine:   "go/ast-wasm",
			Passed:   false,
			Findings: []analyzer.Finding{},
			Error:    "expected JSON string array of source units [{\"name\":\"...\",\"src\":\"...\"}]",
		})
	}

	var units []analyzer.SourceUnit
	if err := json.Unmarshal([]byte(args[0].String()), &units); err != nil {
		return marshalResponse(wasmResponse{
			Engine:   "go/ast-wasm",
			Passed:   false,
			Findings: []analyzer.Finding{},
			Error:    fmt.Sprintf("invalid JSON input: %v", err),
		})
	}

	if len(units) == 0 {
		return marshalResponse(wasmResponse{
			Engine:   "go/ast-wasm",
			Passed:   false,
			Findings: []analyzer.Finding{},
			Error:    "no .gno source units provided",
		})
	}

	for i := range units {
		if strings.TrimSpace(units[i].Name) == "" {
			if len(units) == 1 {
				units[i].Name = "inline.gno"
			} else {
				units[i].Name = fmt.Sprintf("inline_%d.gno", i+1)
			}
		}
	}

	sha := analyzer.ComputePackageSHA256(units)
	findings, err := analyzer.AnalyzeFiles(units)
	if err != nil {
		return marshalResponse(wasmResponse{
			Engine:       "go/ast-wasm",
			Passed:       false,
			SourceSHA256: sha,
			Findings:     []analyzer.Finding{},
			Error:        err.Error(),
		})
	}

	return marshalResponse(wasmResponse{
		Engine:        "go/ast-wasm",
		Passed:        len(findings) == 0,
		FindingsCount: len(findings),
		SourceSHA256:  sha,
		Findings:      findings,
		Error:         "",
	})
}

func main() {
	fn := js.FuncOf(analyzeJSON)
	js.Global().Set("__parallaxAnalyzeJSON", fn)
	js.Global().Set("__parallaxWasmReady", js.ValueOf(true))
	select {}
}
