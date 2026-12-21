package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// scanRawFile walks a raw compose file for keys that the compose resolver
// drops (mem_swappiness, env_file), including files pulled in via include and
// extends. The walk fails closed: anything unparsable becomes an
// invalid_raw_yaml violation, never a silent pass. An unreadable file is a
// hard error.
func scanRawFile(file, repoRoot string, violations *[]Violation, seen map[string]struct{}, depth int) error {
	if depth > 8 {
		return nil
	}
	real := realPath(file)
	if _, dup := seen[real]; dup {
		return nil
	}
	seen[real] = struct{}{}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	doc, err := parseYAMLDocument(data, true)
	if err != nil {
		*violations = append(*violations, Violation{
			Service: "-",
			Rule:    "invalid_raw_yaml",
			Value:   truncateRunes(err.Error(), 120),
		})
		return nil
	}
	if doc == nil {
		return nil
	}
	base := filepath.Dir(real)
	for _, entry := range asList(doc.get("include")) {
		included := any(entry)
		if o := objectOf(entry); o != nil {
			included = o.get("path")
		}
		if name, ok := included.(string); ok {
			if err := scanRawFile(joinPath(base, name), repoRoot, violations, seen, depth+1); err != nil {
				return err
			}
		}
	}
	services := objectOf(doc.get("services"))
	for _, name := range services.keysInOrder() {
		service := objectOf(services.get(name))
		if service == nil {
			continue
		}
		if service.has("mem_swappiness") {
			*violations = append(*violations, Violation{
				Service: name,
				Rule:    "mem_swappiness",
				Value:   service.get("mem_swappiness"),
			})
		}
		for _, entry := range asList(service.get("env_file")) {
			pathValue := any(entry)
			if o := objectOf(entry); o != nil {
				pathValue = o.get("path")
			}
			// Only plain string paths are checked here; that mirrors the
			// reference's isinstance check.
			if path, ok := pathValue.(string); ok && !withinRepo(path, repoRoot) {
				*violations = append(*violations, Violation{
					Service: name,
					Rule:    "env_file_outside_repo",
					Value:   path,
				})
			}
		}
		if ext := objectOf(service.get("extends")); ext != nil {
			if name, ok := ext.get("file").(string); ok {
				if err := scanRawFile(joinPath(base, name), repoRoot, violations, seen, depth+1); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// parseYAMLDocument decodes the first (and only) YAML document.
// It returns a nil object for non-mapping documents (nothing to check),
// an empty object for empty/null documents, and an error for streams the
// strict reference loader would reject (multiple documents, unknown tags,
// malformed YAML).
func parseYAMLDocument(data []byte, strict bool) (*obj, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := decoder.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return newObject(), nil
		}
		return nil, err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("expected a single document in the YAML stream")
	}
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return newObject(), nil
		}
		root = *root.Content[0]
	}
	if root.Kind == 0 || (root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null") {
		// An empty or null document behaves like an empty mapping.
		return newObject(), nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, nil
	}
	return mappingToObject(&root, strict)
}

// checkNodeTag rejects tags the strict reference loader cannot construct
// (compose-specific tags like !override, python tags, ...). yaml.v3 resolves
// implicit tags lazily, hence ShortTag.
func checkNodeTag(node *yaml.Node, strict bool) error {
	if !strict {
		return nil
	}
	switch node.ShortTag() {
	case "!!null", "!!bool", "!!int", "!!float", "!!str", "!!merge", "!!timestamp", "!!seq", "!!map":
		return nil
	default:
		return fmt.Errorf("could not determine a constructor for the tag %s", node.ShortTag())
	}
}

func nodeToValue(node *yaml.Node, strict bool) (any, error) {
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			return nil, nil
		}
		return nodeToValue(node.Content[0], strict)
	case yaml.AliasNode:
		if node.Alias == nil {
			return nil, errors.New("unresolved alias")
		}
		return nodeToValue(node.Alias, strict)
	case yaml.ScalarNode:
		if err := checkNodeTag(node, strict); err != nil {
			return nil, err
		}
		return scalarToValue(node)
	case yaml.MappingNode:
		if err := checkNodeTag(node, strict); err != nil {
			return nil, err
		}
		return mappingToObject(node, strict)
	case yaml.SequenceNode:
		if err := checkNodeTag(node, strict); err != nil {
			return nil, err
		}
		items := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := nodeToValue(child, strict)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		return items, nil
	default:
		return nil, nil
	}
}

func scalarToValue(node *yaml.Node) (any, error) {
	switch node.ShortTag() {
	case "!!null":
		return nil, nil
	case "!!bool":
		if value, err := strconv.ParseBool(node.Value); err == nil {
			return value, nil
		}
		return node.Value, nil
	case "!!int":
		return yamlNumber(node.Value, true), nil
	case "!!float":
		return yamlNumber(node.Value, false), nil
	default:
		// !!str and !!timestamp stay strings.
		return node.Value, nil
	}
}

var jsonNumberPattern = regexp.MustCompile(`^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$`)

// yamlNumber keeps numeric scalars as json.Number so emitted policy values
// keep the number type. Literals the JSON encoder cannot represent
// (inf/nan spellings) fall back to strings.
func yamlNumber(text string, integral bool) any {
	literal := strings.ReplaceAll(text, "_", "")
	if integral {
		if number, err := strconv.ParseInt(literal, 0, 64); err == nil {
			return json.Number(strconv.FormatInt(number, 10))
		}
		if number, err := strconv.ParseUint(literal, 0, 64); err == nil {
			return json.Number(strconv.FormatUint(number, 10))
		}
		return text
	}
	number, err := strconv.ParseFloat(literal, 64)
	if err != nil || math.IsInf(number, 0) || math.IsNaN(number) {
		return text
	}
	if jsonNumberPattern.MatchString(literal) {
		return json.Number(literal)
	}
	// Reformat YAML-only spellings (".5", "1.", ".inf"-free but odd) into
	// valid JSON numbers.
	return json.Number(strconv.FormatFloat(number, 'g', -1, 64))
}

// mappingToObject builds an ordered object from a YAML mapping node with the
// reference loader's merge-key semantics: merged mappings are applied first
// (for a sequence, in reverse order, so the first mapping in the sequence
// wins), and the mapping's own keys override merged values while keeping the
// first insertion position for duplicates.
func mappingToObject(node *yaml.Node, strict bool) (*obj, error) {
	result := newObject()
	type ownEntry struct {
		key  string
		node *yaml.Node
	}
	var own []ownEntry
	var merged []*yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		if keyNode.ShortTag() == "!!merge" {
			switch valueNode.Kind {
			case yaml.MappingNode, yaml.AliasNode:
				merged = append(merged, valueNode)
			case yaml.SequenceNode:
				for j := len(valueNode.Content) - 1; j >= 0; j-- {
					merged = append(merged, valueNode.Content[j])
				}
			default:
				if strict {
					return nil, errors.New("merge value must be a mapping or a sequence of mappings")
				}
			}
			continue
		}
		if err := checkNodeTag(keyNode, strict); err != nil {
			return nil, err
		}
		own = append(own, ownEntry{key: keyNode.Value, node: valueNode})
	}
	applyMerged := func(mergedNode *yaml.Node) error {
		target := mergedNode
		if target.Kind == yaml.AliasNode {
			if target.Alias == nil {
				return errors.New("unresolved alias")
			}
			target = target.Alias
		}
		if target.Kind != yaml.MappingNode {
			if strict {
				return errors.New("merge value must be a mapping")
			}
			return nil
		}
		flat, err := mappingToObject(target, strict)
		if err != nil {
			return err
		}
		for _, key := range flat.keysInOrder() {
			result.set(key, flat.get(key))
		}
		return nil
	}
	for _, mergedNode := range merged {
		if err := applyMerged(mergedNode); err != nil {
			return nil, err
		}
	}
	for _, entry := range own {
		value, err := nodeToValue(entry.node, strict)
		if err != nil {
			return nil, err
		}
		result.set(entry.key, value)
	}
	return result, nil
}
