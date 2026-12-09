// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"fmt"
	"strconv"
	"strings"
)

// DefineOptionType names the closed set of typed values a Zig -D option may
// bind. Free-form strings are deliberately absent: every bound -D value is a
// boolean, a canonical non-negative base-10 integer, or one member of an
// explicit reviewed enum list.
type DefineOptionType string

const (
	DefineTypeBool DefineOptionType = "bool"
	DefineTypeInt  DefineOptionType = "int"
	DefineTypeEnum DefineOptionType = "enum"

	// MaxDefineArguments bounds how many -D options one task schema may declare.
	MaxDefineArguments = 16
	// MaxDefineEnumValues bounds how many choices one enum -D option may list.
	MaxDefineEnumValues = 32
)

// DefineOption declares one reviewed -D<name>=<value> option a zig build task
// may bind through BindArguments.
type DefineOption struct {
	Name   string           `json:"name"`
	Type   DefineOptionType `json:"type"`
	Values []string         `json:"values,omitempty"`
}

// ValidDefineToken reports whether value is a single safe token for a -D
// option value or enum choice: non-empty, bounded, printable non-space ASCII,
// no leading dash, no '=', and no shell metacharacter.
func ValidDefineToken(value string) bool {
	if value == "" || len(value) > MaxArgumentValueBytes {
		return false
	}
	if strings.HasPrefix(value, "-") || strings.ContainsRune(value, '=') {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char <= 0x20 || char > 0x7e {
			return false
		}
		if strings.IndexByte(shellMetacharacters, char) >= 0 {
			return false
		}
	}
	return true
}

// ValidDefineValue reports whether value satisfies both the token allowlist and
// the declared type of option.
func ValidDefineValue(option DefineOption, value string) bool {
	if !ValidDefineToken(value) {
		return false
	}
	switch option.Type {
	case DefineTypeBool:
		return value == "true" || value == "false"
	case DefineTypeInt:
		parsed, err := strconv.ParseInt(value, 10, 64)
		return err == nil && parsed >= 0 && strconv.FormatInt(parsed, 10) == value
	case DefineTypeEnum:
		for _, candidate := range option.Values {
			if value == candidate {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func validateDeclaredDefines(defines []DefineOption, declared map[string]bool) error {
	if len(defines) > MaxDefineArguments {
		return fmt.Errorf("%w: at most %d -D define arguments", ErrInvalidCatalog, MaxDefineArguments)
	}
	for _, option := range defines {
		if !ValidArgumentName(option.Name) {
			return fmt.Errorf("%w: invalid -D argument name %q", ErrInvalidCatalog, option.Name)
		}
		if declared[option.Name] {
			return fmt.Errorf("%w: argument %q is declared twice", ErrInvalidCatalog, option.Name)
		}
		declared[option.Name] = true
		if err := validateDefineOption(option); err != nil {
			return err
		}
	}
	return nil
}

func validateDefineOption(option DefineOption) error {
	switch option.Type {
	case DefineTypeBool, DefineTypeInt:
		if len(option.Values) != 0 {
			return fmt.Errorf("%w: -D option %q of type %q may not declare enum values",
				ErrInvalidCatalog, option.Name, option.Type)
		}
		return nil
	case DefineTypeEnum:
		if len(option.Values) == 0 || len(option.Values) > MaxDefineEnumValues {
			return fmt.Errorf("%w: enum -D option %q must declare 1..%d values",
				ErrInvalidCatalog, option.Name, MaxDefineEnumValues)
		}
		seen := make(map[string]bool, len(option.Values))
		for _, value := range option.Values {
			if !ValidDefineToken(value) {
				return fmt.Errorf("%w: enum -D option %q declares an invalid value %q",
					ErrInvalidCatalog, option.Name, value)
			}
			if seen[value] {
				return fmt.Errorf("%w: enum -D option %q declares value %q twice",
					ErrInvalidCatalog, option.Name, value)
			}
			seen[value] = true
		}
		return nil
	default:
		return fmt.Errorf("%w: -D option %q declares unsupported type %q; only bool, int and enum are allowed (free-form strings are refused)",
			ErrInvalidCatalog, option.Name, option.Type)
	}
}

func bindDefines(defines []DefineOption, values map[string]string) ([]string, error) {
	bound := make([]string, 0, len(defines))
	for _, option := range defines {
		value, supplied := values[option.Name]
		if !supplied {
			continue
		}
		if !ValidDefineValue(option, value) {
			return nil, fmt.Errorf("%w: invalid %s value for -D%s", ErrInvalidCatalog, option.Type, option.Name)
		}
		bound = append(bound, "-D"+option.Name+"="+value)
	}
	return bound, nil
}

func validateBoundOptions(taskName string, schema ArgsSchema, rest []string) error {
	nextFlag, nextDefine := 0, 0
	inDefines := false
	for _, element := range rest {
		if strings.HasPrefix(element, "--") {
			if inDefines {
				return fmt.Errorf("%w: task %q holds flag %q after a -D option", ErrInvalidCatalog, taskName, element)
			}
			next, err := matchBoundFlag(taskName, schema.Flags, nextFlag, element)
			if err != nil {
				return err
			}
			nextFlag = next
			continue
		}
		if strings.HasPrefix(element, "-D") {
			inDefines = true
			next, err := matchBoundDefine(taskName, schema.Defines, nextDefine, element)
			if err != nil {
				return err
			}
			nextDefine = next
			continue
		}
		return fmt.Errorf("%w: task %q holds %q, which no binding of its schema produces",
			ErrInvalidCatalog, taskName, element)
	}
	return nil
}

func matchBoundFlag(taskName string, flags []string, next int, element string) (int, error) {
	name, value, split := strings.Cut(strings.TrimPrefix(element, "--"), "=")
	if !split || name == "" {
		return 0, fmt.Errorf("%w: task %q holds %q, which no binding of its schema produces",
			ErrInvalidCatalog, taskName, element)
	}
	index := -1
	for i := next; i < len(flags); i++ {
		if flags[i] == name {
			index = i
			break
		}
	}
	if index < 0 {
		return 0, fmt.Errorf("%w: task %q binds no flag %q after the flags already read",
			ErrInvalidCatalog, taskName, name)
	}
	if !ValidArgumentValue(value) {
		return 0, fmt.Errorf("%w: task %q holds an invalid value for flag %q",
			ErrInvalidCatalog, taskName, name)
	}
	return index + 1, nil
}

func matchBoundDefine(taskName string, defines []DefineOption, next int, element string) (int, error) {
	name, value, split := strings.Cut(strings.TrimPrefix(element, "-D"), "=")
	if !split || name == "" {
		return 0, fmt.Errorf("%w: task %q holds %q, which no binding of its schema produces",
			ErrInvalidCatalog, taskName, element)
	}
	index := -1
	for i := next; i < len(defines); i++ {
		if defines[i].Name == name {
			index = i
			break
		}
	}
	if index < 0 {
		return 0, fmt.Errorf("%w: task %q binds no -D option %q after the options already read",
			ErrInvalidCatalog, taskName, name)
	}
	if !ValidDefineValue(defines[index], value) {
		return 0, fmt.Errorf("%w: task %q holds an invalid %s value for -D%s",
			ErrInvalidCatalog, taskName, defines[index].Type, name)
	}
	return index + 1, nil
}

func defineNameArgvClaims(arg string) (string, bool) {
	if !strings.HasPrefix(arg, "-D") || arg == "-D" {
		return "", false
	}
	name, _, _ := strings.Cut(strings.TrimPrefix(arg, "-D"), "=")
	return name, name != ""
}
