// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	maxZonFileBytes = 2 << 20
	maxZonDepth     = 64
)

// ZonDependency represents one entry in a Zig build.zig.zon .dependencies table.
type ZonDependency struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
	Hash string `json:"hash,omitempty"`
	Path string `json:"path,omitempty"`
	Lazy bool   `json:"lazy,omitempty"`
}

// ZonManifest holds the parsed fields of a Zig 0.17.0 build.zig.zon manifest.
type ZonManifest struct {
	Name              string                   `json:"name"`
	Version           string                   `json:"version"`
	Fingerprint       uint64                   `json:"fingerprint"`
	HasFingerprint    bool                     `json:"has_fingerprint"`
	MinimumZigVersion string                   `json:"minimum_zig_version,omitempty"`
	Dependencies      map[string]ZonDependency `json:"dependencies"`
}

// ParseZonFile reads and parses a bounded regular build.zig.zon file from disk.
func ParseZonFile(path string) (ZonManifest, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return ZonManifest{}, fmt.Errorf("read %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return ZonManifest{}, fmt.Errorf("read %s: must be a regular file", path)
	}
	if info.Size() > maxZonFileBytes {
		return ZonManifest{}, fmt.Errorf("read %s: exceeds %d byte limit", path, maxZonFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return ZonManifest{}, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return ZonManifest{}, fmt.Errorf("read %s: file changed or is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxZonFileBytes+1))
	if err != nil {
		return ZonManifest{}, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > maxZonFileBytes {
		return ZonManifest{}, fmt.Errorf("read %s: exceeds %d byte limit", path, maxZonFileBytes)
	}
	manifest, err := ParseZon(string(data))
	if err != nil {
		return ZonManifest{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return manifest, nil
}

// ParseZon parses a Zig 0.17.0 build.zig.zon document into a ZonManifest.
func ParseZon(src string) (ZonManifest, error) {
	p := &zonParser{tokens: lexZon(src)}
	if p.err != nil {
		return ZonManifest{}, p.err
	}
	root, err := p.parseValue()
	if err != nil {
		return ZonManifest{}, err
	}
	if p.pos < len(p.tokens) {
		return ZonManifest{}, fmt.Errorf("unexpected trailing token %q", p.tokens[p.pos].text)
	}
	fields, ok := root.(map[string]any)
	if !ok {
		return ZonManifest{}, errors.New("build.zig.zon root must be a struct literal")
	}

	m := ZonManifest{Dependencies: make(map[string]ZonDependency)}
	if v, ok := fields["name"].(string); ok {
		m.Name = v
	}
	if v, ok := fields["version"].(string); ok {
		m.Version = v
	}
	if v, ok := fields["minimum_zig_version"].(string); ok {
		m.MinimumZigVersion = v
	}
	if rawFP, exists := fields["fingerprint"]; exists {
		fp, ok := rawFP.(uint64)
		if !ok {
			return ZonManifest{}, fmt.Errorf("invalid .fingerprint value %T", rawFP)
		}
		m.Fingerprint = fp
		m.HasFingerprint = true
	}
	if rawDeps, exists := fields["dependencies"]; exists {
		depMap, ok := rawDeps.(map[string]any)
		if !ok {
			return ZonManifest{}, errors.New(".dependencies must be a struct literal")
		}
		for depName, rawDep := range depMap {
			depFields, ok := rawDep.(map[string]any)
			if !ok {
				return ZonManifest{}, fmt.Errorf("dependency %q must be a struct literal", depName)
			}
			dep := ZonDependency{Name: depName}
			if v, ok := depFields["url"].(string); ok {
				dep.URL = v
			}
			if v, ok := depFields["hash"].(string); ok {
				dep.Hash = v
			}
			if v, ok := depFields["path"].(string); ok {
				dep.Path = v
			}
			if v, ok := depFields["lazy"].(bool); ok {
				dep.Lazy = v
			}
			m.Dependencies[depName] = dep
		}
	}
	return m, nil
}

// EnsureDependencyLazy guarantees that `.lazy = true,` is set inside the named
// dependency block of a build.zig.zon source text. It is used after running
// `zig fetch --save=zig_mcp` so lazy-only pins never silently become eager.
func EnsureDependencyLazy(src, depName string) (string, error) {
	manifest, err := ParseZon(src)
	if err != nil {
		return "", err
	}
	dep, exists := manifest.Dependencies[depName]
	if !exists {
		return "", fmt.Errorf("dependency %q not found in build.zig.zon", depName)
	}
	if dep.Lazy {
		return src, nil
	}
	needle := "." + depName + " = .{"
	start := strings.Index(src, needle)
	if start < 0 {
		return "", fmt.Errorf("cannot locate dependency block %q in build.zig.zon", depName)
	}
	bodyStart := start + len(needle)
	depth := 1
	inStr := false
	escaped := false
	inComment := false
	closeIdx := -1
	for i := bodyStart; i < len(src); i++ {
		c := src[i]
		if inComment {
			if c == '\n' {
				inComment = false
			}
			continue
		}
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			inComment = true
			i++
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				closeIdx = i
				break
			}
		}
	}
	if closeIdx < 0 {
		return "", fmt.Errorf("unterminated dependency block %q", depName)
	}
	lineStart := strings.LastIndexByte(src[:closeIdx], '\n') + 1
	indent := src[lineStart:closeIdx]
	fieldIndent := indent + "    "
	insert := fieldIndent + ".lazy = true,\n"
	updated := src[:lineStart] + insert + src[lineStart:]
	if _, err := ParseZon(updated); err != nil {
		return "", fmt.Errorf("rewritten build.zig.zon failed parse: %w", err)
	}
	return updated, nil
}

type zonTokKind int

const (
	tokStructOpen zonTokKind = iota // .{
	tokRBrace                       // }
	tokEq                           // =
	tokComma                        // ,
	tokDotIdent                     // .ident
	tokString                       // "..."
	tokAtom                         // number / bool / ident
	tokInvalid
)

type zonToken struct {
	kind zonTokKind
	text string
}

func lexZon(src string) []zonToken {
	var toks []zonToken
	for i := 0; i < len(src); {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '.' && i+1 < len(src) && src[i+1] == '{' {
			toks = append(toks, zonToken{kind: tokStructOpen, text: ".{"})
			i += 2
			continue
		}
		if c == '}' {
			toks = append(toks, zonToken{kind: tokRBrace, text: "}"})
			i++
			continue
		}
		if c == '=' {
			toks = append(toks, zonToken{kind: tokEq, text: "="})
			i++
			continue
		}
		if c == ',' {
			toks = append(toks, zonToken{kind: tokComma, text: ","})
			i++
			continue
		}
		if c == '"' {
			start := i
			i++
			escaped := false
			closed := false
			for i < len(src) {
				ch := src[i]
				i++
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == '"' {
					closed = true
					break
				}
			}
			if !closed {
				toks = append(toks, zonToken{kind: tokInvalid, text: src[start:]})
				return toks
			}
			toks = append(toks, zonToken{kind: tokString, text: src[start:i]})
			continue
		}
		if c == '.' && i+1 < len(src) {
			if src[i+1] == '@' && i+2 < len(src) && src[i+2] == '"' {
				start := i + 2
				i += 3
				escaped := false
				closed := false
				for i < len(src) {
					ch := src[i]
					i++
					if escaped {
						escaped = false
						continue
					}
					if ch == '\\' {
						escaped = true
						continue
					}
					if ch == '"' {
						closed = true
						break
					}
				}
				if !closed {
					toks = append(toks, zonToken{kind: tokInvalid, text: src[start:]})
					return toks
				}
				unq, err := strconv.Unquote(src[start:i])
				if err != nil {
					toks = append(toks, zonToken{kind: tokInvalid, text: src[start:i]})
					return toks
				}
				toks = append(toks, zonToken{kind: tokDotIdent, text: unq})
				continue
			}
			if isIdentStart(src[i+1]) {
				i++
				start := i
				for i < len(src) && isIdentChar(src[i]) {
					i++
				}
				toks = append(toks, zonToken{kind: tokDotIdent, text: src[start:i]})
				continue
			}
		}
		start := i
		for i < len(src) && !strings.ContainsRune(" \t\r\n={},\"", rune(src[i])) {
			i++
		}
		if i == start {
			toks = append(toks, zonToken{kind: tokInvalid, text: src[i : i+1]})
			return toks
		}
		toks = append(toks, zonToken{kind: tokAtom, text: src[start:i]})
	}
	return toks
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentChar(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

type zonParser struct {
	tokens []zonToken
	pos    int
	depth  int
	err    error
}

func (p *zonParser) parseValue() (any, error) {
	if p.pos >= len(p.tokens) {
		return nil, errors.New("unexpected end of build.zig.zon")
	}
	tok := p.tokens[p.pos]
	switch tok.kind {
	case tokStructOpen:
		return p.parseBrace()
	case tokString:
		p.pos++
		return strconv.Unquote(tok.text)
	case tokDotIdent:
		p.pos++
		return tok.text, nil
	case tokAtom:
		p.pos++
		switch tok.text {
		case "true":
			return true, nil
		case "false":
			return false, nil
		case "null":
			return nil, nil
		}
		cleaned := strings.ReplaceAll(tok.text, "_", "")
		if u, err := strconv.ParseUint(cleaned, 0, 64); err == nil {
			return u, nil
		}
		return tok.text, nil
	default:
		return nil, fmt.Errorf("unexpected token %q", tok.text)
	}
}

func (p *zonParser) parseBrace() (any, error) {
	p.depth++
	if p.depth > maxZonDepth {
		return nil, fmt.Errorf("build.zig.zon nesting exceeds maximum depth %d", maxZonDepth)
	}
	defer func() { p.depth-- }()
	p.pos++
	if p.pos < len(p.tokens) && p.tokens[p.pos].kind == tokRBrace {
		p.pos++
		return map[string]any{}, nil
	}
	if p.pos+1 < len(p.tokens) && p.tokens[p.pos].kind == tokDotIdent && p.tokens[p.pos+1].kind == tokEq {
		out := make(map[string]any)
		for p.pos < len(p.tokens) && p.tokens[p.pos].kind != tokRBrace {
			if p.tokens[p.pos].kind != tokDotIdent {
				return nil, fmt.Errorf("expected .field name, got %q", p.tokens[p.pos].text)
			}
			key := p.tokens[p.pos].text
			p.pos++
			if p.pos >= len(p.tokens) || p.tokens[p.pos].kind != tokEq {
				return nil, fmt.Errorf("expected '=' after .%s", key)
			}
			p.pos++
			val, err := p.parseValue()
			if err != nil {
				return nil, fmt.Errorf("field .%s: %w", key, err)
			}
			out[key] = val
			if p.pos < len(p.tokens) && p.tokens[p.pos].kind == tokComma {
				p.pos++
			}
		}
		if p.pos >= len(p.tokens) || p.tokens[p.pos].kind != tokRBrace {
			return nil, errors.New("unterminated struct literal")
		}
		p.pos++
		return out, nil
	}
	var list []any
	for p.pos < len(p.tokens) && p.tokens[p.pos].kind != tokRBrace {
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		list = append(list, val)
		if p.pos < len(p.tokens) && p.tokens[p.pos].kind == tokComma {
			p.pos++
		}
	}
	if p.pos >= len(p.tokens) || p.tokens[p.pos].kind != tokRBrace {
		return nil, errors.New("unterminated tuple literal")
	}
	p.pos++
	return list, nil
}
