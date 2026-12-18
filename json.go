package agenttether

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrDestination = errors.New("missing JSON destination")
	ErrDepth       = errors.New("JSON exceeds the nesting limit")
	ErrUnicode     = errors.New("invalid Unicode in JSON")
	ErrTrailing    = errors.New("trailing JSON content")
	ErrDuplicate   = errors.New("duplicate or invalid JSON member")
	ErrUnknown     = errors.New("unknown or noncanonical JSON member")
	ErrAmbiguous   = errors.New("ambiguous JSON member contract")
	ErrDelimiter   = errors.New("invalid JSON delimiter")
)

// StrictDecode rejects duplicate object members as well as unknown fields and
// trailing content. Last-key-wins would make validation and model audits disagree.
func StrictDecode(data []byte, out any) error {
	if len(data) > MaxFrame {
		return ErrSize
	}
	if out == nil || reflect.TypeOf(out).Kind() != reflect.Pointer || reflect.ValueOf(out).IsNil() {
		return ErrDestination
	}
	if !utf8.Valid(data) || !validEscapes(data) {
		return ErrUnicode
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := uniqueJSON(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrTrailing
	}
	if err := exactFields(data, reflect.TypeOf(out)); err != nil {
		return err
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	d.DisallowUnknownFields()
	return d.Decode(out)
}

func exactFields(raw []byte, typ reflect.Type) error {
	if typ == reflect.TypeOf(json.RawMessage{}) {
		return nil
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == reflect.TypeOf(json.RawMessage{}) || typ == reflect.TypeOf([]byte{}) || typ == reflect.TypeOf(time.Time{}) {
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	switch typ.Kind() {
	case reflect.Map:
		if typ.Key().Kind() != reflect.String {
			return ErrDestination
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return err
		}
		for _, value := range obj {
			if err := exactFields(value, typ.Elem()); err != nil {
				return err
			}
		}
	case reflect.Struct:
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return err
		}
		fields := map[string]reflect.Type{}
		if err := collectExactFields(typ, fields, map[reflect.Type]bool{}); err != nil {
			return err
		}
		for key, value := range object {
			child, ok := fields[key]
			if !ok {
				return ErrUnknown
			}
			if err := exactFields(value, child); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		var rows []json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		for _, row := range rows {
			if err := exactFields(row, typ.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

// encoding/json promotes tagged fields of anonymous embedded structs. Host
// protocol records can embed such structs. Keep the
// closed-name check and reject ambiguous promotions rather than guessing.
func collectExactFields(typ reflect.Type, fields map[string]reflect.Type, path map[reflect.Type]bool) error {
	if path[typ] {
		return ErrAmbiguous
	}
	path[typ] = true
	defer delete(path, typ)
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)

		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if f.Tag.Get("json") == "-" {
			continue
		}
		child := f.Type
		for child.Kind() == reflect.Pointer {
			child = child.Elem()
		}
		if f.Anonymous && name == "" && child.Kind() == reflect.Struct {
			if err := collectExactFields(child, fields, path); err != nil {
				return err
			}
			continue
		}
		if name == "" {
			name = f.Name
		}
		if f.PkgPath == "" {
			if _, exists := fields[name]; exists {
				return ErrAmbiguous
			}
			fields[name] = f.Type
		}
	}
	return nil
}

func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 128 {
		return ErrDepth
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	mark, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= 128 {
		return ErrDepth
	}
	switch mark {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return ErrDuplicate
			}
			seen[name] = true
			if err := uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return ErrDelimiter
	}
	_, err = d.Token()
	return err
}

// validEscapes rejects unpaired UTF-16 surrogates before encoding/json replaces them.
func validEscapes(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) || data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return false
		}
		n, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if n < 0xd800 || n > 0xdfff {
			continue
		}
		if n >= 0xdc00 || i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}
