package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// obj is a decoded JSON object that preserves the key order of the input.
// The validator reports violations in the order the resolver emitted the
// services (and top-level sections), so the order must survive decoding;
// plain maps would randomise it.
type obj struct {
	keys []string
	vals map[string]any
}

func newObject() *obj {
	return &obj{vals: map[string]any{}}
}

// set stores a value. Existing keys keep their position (last value wins),
// which mirrors how Python dict construction behaves on duplicate keys.
func (o *obj) set(key string, value any) {
	if o == nil {
		return
	}
	if _, ok := o.vals[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.vals[key] = value
}

func (o *obj) get(key string) any {
	if o == nil {
		return nil
	}
	return o.vals[key]
}

func (o *obj) has(key string) bool {
	if o == nil {
		return false
	}
	_, ok := o.vals[key]
	return ok
}

func (o *obj) keysInOrder() []string {
	if o == nil {
		return nil
	}
	return o.keys
}

func (o *obj) length() int {
	if o == nil {
		return 0
	}
	return len(o.keys)
}

// MarshalJSON emits the object with its keys in the preserved input order,
// so nested decoded structures keep their exact shape as violation values.
func (o *obj) MarshalJSON() ([]byte, error) {
	if o == nil {
		return []byte("null"), nil
	}
	var buffer bytes.Buffer
	buffer.WriteByte('{')
	for index, key := range o.keys {
		if index > 0 {
			buffer.WriteByte(',')
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		buffer.Write(encodedKey)
		buffer.WriteByte(':')
		encodedValue, err := json.Marshal(o.vals[key])
		if err != nil {
			return nil, err
		}
		buffer.Write(encodedValue)
	}
	buffer.WriteByte('}')
	return buffer.Bytes(), nil
}

// objectOf is a nil-safe type assertion for decoded objects.
func objectOf(value any) *obj {
	o, _ := value.(*obj)
	return o
}

// decodeJSONOrdered parses JSON like encoding/json with UseNumber, but keeps
// object key order and keeps numbers as json.Number so that whole numbers do
// not decay into floats (violation values must keep their type).
func decodeJSONOrdered(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := decodeJSONValue(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing data after the JSON document")
	}
	return value, nil
}

func decodeJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	return decodeJSONToken(decoder, token)
}

func decodeJSONToken(decoder *json.Decoder, token json.Token) (any, error) {
	switch token {
	case json.Delim('{'):
		object := newObject()
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("unexpected object key %v", keyToken)
			}
			value, err := decodeJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			object.set(key, value)
		}
		if _, err := decoder.Token(); err != nil {
			return nil, err
		}
		return object, nil
	case json.Delim('['):
		items := []any{}
		for decoder.More() {
			value, err := decodeJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		if _, err := decoder.Token(); err != nil {
			return nil, err
		}
		return items, nil
	default:
		return token, nil
	}
}
