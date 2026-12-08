package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Finding represents a single Gno v1.8 Interrealm-v2 static analysis diagnostic.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Detail   string `json:"detail"`
}

// SourceUnit represents a single .gno source file for AST analysis and SHA-256 hashing.
type SourceUnit struct {
	Name string `json:"name"`
	Src  string `json:"src"`
}

type parsedUnit struct {
	name   string
	pkgKey string
	fset   *token.FileSet
	file   *ast.File
}

// AnalyzeSource runs all 7 Interrealm-v2 rules on a single file (convenience wrapper).
func AnalyzeSource(filename, src string) []Finding {
	findings, _ := AnalyzeFiles([]SourceUnit{{Name: filename, Src: src}})
	return findings
}

// AnalyzeFiles runs a two-pass Go AST analysis across one or more .gno files:
// Pass 1 collects no-anchor defined types across all files in each package so cross-file
// receiver methods are caught by APPLY-CLASS-NO-ANCHOR; Pass 2 runs all 7 Interrealm-v2 rules.
func AnalyzeFiles(units []SourceUnit) ([]Finding, error) {
	if len(units) == 0 {
		return nil, errors.New("no .gno source units provided")
	}

	parsed := make([]parsedUnit, 0, len(units))
	noAnchorByPkg := make(map[string]map[string]bool)

	// Pass 1: Parse every file (failing explicitly on syntax errors) and index no-anchor types per package.
	for _, u := range units {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, u.Name, u.Src, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", u.Name, err)
		}
		normDir := path.Dir(strings.ReplaceAll(u.Name, "\\", "/"))
		pkgKey := normDir + "::" + file.Name.Name
		if noAnchorByPkg[pkgKey] == nil {
			noAnchorByPkg[pkgKey] = make(map[string]bool)
		}
		collectNoAnchorTypes(file, noAnchorByPkg[pkgKey])
		parsed = append(parsed, parsedUnit{
			name:   u.Name,
			pkgKey: pkgKey,
			fset:   fset,
			file:   file,
		})
	}

	// Pass 2: Evaluate all 7 Gno v1.8 Interrealm-v2 security rules with package-wide type context.
	findings := make([]Finding, 0)
	for _, pu := range parsed {
		findings = append(findings, analyzeAST(pu.name, pu.fset, pu.file, noAnchorByPkg[pu.pkgKey])...)
	}
	return findings, nil
}

// ComputePackageSHA256 computes a deterministic, OS-independent 64-char lowercase hex SHA-256
// digest over a package's non-test .gno source units so Windows, Linux, Browser WASM, and
// ABCI vm/qfile produce the exact same digest.
func ComputePackageSHA256(units []SourceUnit) string {
	type normUnit struct {
		base string
		src  string
	}
	cloned := make([]normUnit, 0, len(units))
	for _, u := range units {
		if strings.TrimSpace(u.Src) == "" {
			continue
		}
		normName := strings.TrimSpace(strings.ReplaceAll(u.Name, "\\", "/"))
		if normName == "" {
			continue
		}
		base := path.Base(filepath.ToSlash(normName))
		if base == "" || base == "." || base == "/" || strings.HasSuffix(base, "_test.gno") {
			continue
		}
		normSrc := strings.ReplaceAll(u.Src, "\r\n", "\n")
		cloned = append(cloned, normUnit{
			base: base,
			src:  normSrc,
		})
	}

	sort.Slice(cloned, func(i, j int) bool {
		if cloned[i].base != cloned[j].base {
			return cloned[i].base < cloned[j].base
		}
		return cloned[i].src < cloned[j].src
	})

	h := sha256.New()
	_, _ = io.WriteString(h, "parallax-gno-v1\n")
	for _, item := range cloned {
		_, _ = io.WriteString(h, item.base)
		_, _ = io.WriteString(h, "\x00")
		_, _ = io.WriteString(h, item.src)
		_, _ = io.WriteString(h, "\x00")
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum)
}

func collectNoAnchorTypes(file *ast.File, out map[string]bool) {
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			switch ts.Type.(type) {
			case *ast.Ident, *ast.ArrayType, *ast.MapType, *ast.FuncType:
				out[ts.Name.Name] = true
			}
		}
	}
}

func analyzeAST(filename string, fset *token.FileSet, file *ast.File, noAnchorTypes map[string]bool) []Finding {
	findings := make([]Finding, 0)

	// Rule 6: Deprecated `import "std"` check.
	for _, imp := range file.Imports {
		if strings.Trim(imp.Path.Value, `"`) == "std" {
			pos := fset.Position(imp.Pos())
			findings = append(findings, Finding{
				Rule:     "LEGACY-STD-IMPORT",
				Severity: "MEDIUM",
				File:     filename,
				Line:     pos.Line,
				Detail:   `imports deprecated "std" package instead of Gno v1.8 "chain", "chain/banker", "chain/runtime"`,
			})
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.InterfaceType:
			if node.Methods == nil {
				return true
			}
			for _, m := range node.Methods.List {
				fnType, ok := m.Type.(*ast.FuncType)
				if !ok {
					continue
				}
				// Rule 1: Class 1a/1b cur-disclosure (realm parameter inside interface method).
				if fnType.Params != nil {
					for _, p := range fnType.Params.List {
						if ident, ok := p.Type.(*ast.Ident); ok && ident.Name == "realm" {
							pos := fset.Position(m.Pos())
							findings = append(findings, Finding{
								Rule:     "CLASS-1AB-CUR-DISCLOSURE",
								Severity: "CRITICAL",
								File:     filename,
								Line:     pos.Line,
								Detail:   "interface method accepts a `realm` capability token (allows hostile impl to impersonate realm or caller)",
							})
						}
					}
				}
				// Rule 4: Class 3 marker-embedding bypass (unexported marker method in interface).
				for _, name := range m.Names {
					if !ast.IsExported(name.Name) && (fnType.Params == nil || len(fnType.Params.List) == 0) {
						pos := fset.Position(name.Pos())
						findings = append(findings, Finding{
							Rule:     "CLASS-3-SEAL-EMBED-BYPASS",
							Severity: "HIGH",
							File:     filename,
							Line:     pos.Line,
							Detail:   fmt.Sprintf("unexported marker method %q is bypassable via struct embedding in Gno; use a nominal concrete-type switch", name.Name),
						})
					}
				}
			}

		case *ast.FuncDecl:
			if node.Type == nil || node.Type.Params == nil || node.Body == nil {
				return true
			}
			// Rule 7: Apply-Class No-Anchor Laundering (gno-interrealm-v2.md section 4.4).
			// Exported method on a no-anchor defined type (primitive/slice/map/func) that invokes a callback param.
			if node.Recv != nil && len(node.Recv.List) > 0 && ast.IsExported(node.Name.Name) {
				recvType := recvBaseIdent(node.Recv.List[0].Type)
				if noAnchorTypes[recvType] {
					cbNames := make(map[string]bool)
					for _, p := range node.Type.Params.List {
						if _, isFn := p.Type.(*ast.FuncType); isFn {
							for _, nm := range p.Names {
								cbNames[nm.Name] = true
							}
						}
					}
					if len(cbNames) > 0 {
						invoked := false
						ast.Inspect(node.Body, func(bn ast.Node) bool {
							if ce, ok := bn.(*ast.CallExpr); ok {
								if id, ok2 := ce.Fun.(*ast.Ident); ok2 && cbNames[id.Name] {
									invoked = true
								}
							}
							return !invoked
						})
						if invoked {
							pos := fset.Position(node.Pos())
							findings = append(findings, Finding{
								Rule:     "APPLY-CLASS-NO-ANCHOR",
								Severity: "HIGH",
								File:     filename,
								Line:     pos.Line,
								Detail:   fmt.Sprintf("method (%s).%s invokes a callback on a no-anchor receiver (gno-interrealm-v2 sec 4.4 authority laundering)", recvType, node.Name.Name),
							})
						}
					}
				}
			}

			var rlmNames []string
			isFirstRealm := false
			for idx, field := range node.Type.Params.List {
				if ident, ok := field.Type.(*ast.Ident); ok && ident.Name == "realm" {
					if idx == 0 {
						isFirstRealm = true
					} else {
						for _, nm := range field.Names {
							if nm.Name != "" && nm.Name != "_" {
								rlmNames = append(rlmNames, nm.Name)
							}
						}
					}
				}
				// Rule 2: Exported crossing function taking suspicious caller/owner identity param.
				if isFirstRealm && ast.IsExported(node.Name.Name) && idx > 0 {
					for _, nm := range field.Names {
						low := strings.ToLower(nm.Name)
						if low == "caller" || low == "sender" || low == "calleraddr" {
							pos := fset.Position(nm.Pos())
							findings = append(findings, Finding{
								Rule:     "CLASS-2-DESIGNATION-FORGERY",
								Severity: "HIGH",
								File:     filename,
								Line:     pos.Line,
								Detail:   fmt.Sprintf("exported crossing func %s takes identity param %q; derive caller from cur.Previous().Address()", node.Name.Name, nm.Name),
							})
						}
					}
				}
			}

			// Rule 3: Every non-first `rlm realm` parameter used without rlm.IsCurrent() check.
			for _, rlmName := range rlmNames {
				hasIsCurrent := false
				readsIdentity := false
				ast.Inspect(node.Body, func(bn ast.Node) bool {
					if sel, ok := bn.(*ast.SelectorExpr); ok {
						if x, ok2 := sel.X.(*ast.Ident); ok2 && x.Name == rlmName {
							switch sel.Sel.Name {
							case "IsCurrent":
								hasIsCurrent = true
							case "Address", "PkgPath", "Previous":
								readsIdentity = true
							}
						}
					}
					return true
				})
				if readsIdentity && !hasIsCurrent {
					pos := fset.Position(node.Pos())
					findings = append(findings, Finding{
						Rule:     "CLASS-2-MISSING-ISCURRENT",
						Severity: "CRITICAL",
						File:     filename,
						Line:     pos.Line,
						Detail:   fmt.Sprintf("func %s reads identity from non-crossing realm %q without guarding %s.IsCurrent()", node.Name.Name, rlmName, rlmName),
					})
				}
			}

		case *ast.CallExpr:
			// Rule 5: Section 5.5 unanchored sub-realm prefix check (catches both PkgPath() and pkgPath vars).
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "HasPrefix" && len(node.Args) == 2 {
				arg0 := exprString(node.Args[0])
				arg1 := exprString(node.Args[1])
				if strings.Contains(strings.ToLower(arg0), "pkgpath") && !strings.Contains(arg1, "#") {
					pos := fset.Position(node.Pos())
					findings = append(findings, Finding{
						Rule:     "SEC-5.5-SUBREALM-PREFIX",
						Severity: "HIGH",
						File:     filename,
						Line:     pos.Line,
						Detail:   `strings.HasPrefix on pkgPath without "#" anchor matches sibling packages; use p == host || strings.HasPrefix(p, host+"#")`,
					})
				}
			}
		}
		return true
	})

	return findings
}

func recvBaseIdent(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.StarExpr:
		return recvBaseIdent(v.X)
	default:
		return ""
	}
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	case *ast.CallExpr:
		return exprString(v.Fun) + "()"
	case *ast.BasicLit:
		return v.Value
	case *ast.BinaryExpr:
		return exprString(v.X) + v.Op.String() + exprString(v.Y)
	default:
		return ""
	}
}
