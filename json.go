package agenttether

import (
	"context"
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
	ErrValues      = errors.New("JSON exceeds the value limit")
	ErrUnicode     = errors.New("invalid Unicode in JSON")
	ErrTrailing    = errors.New("trailing JSON content")
	ErrDuplicate   = errors.New("duplicate or invalid JSON member")
	ErrUnknown     = errors.New("unknown or noncanonical JSON member")
	ErrAmbiguous   = errors.New("ambiguous JSON member contract")
	ErrDelimiter   = errors.New("invalid JSON delimiter")
)

// maxJSONValues caps total JSON values (containers, elements and object
// members) processed during expanded strict decoding (limit > MaxFrame) so
// expanded byte limits cannot be abused with multi-million-element arrays or
// maps to exhaust host memory. Attempt-mode decoding within MaxFrame does not
// impose this extra ceiling.
const maxJSONValues = 16384

var (
	rawMessageType = reflect.TypeOf(json.RawMessage{})
	byteSliceType  = reflect.TypeOf([]byte{})
	timeType       = reflect.TypeOf(time.Time{})
)

func contextCause(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return context.Cause(ctx)
}

type contextBytesReader struct {
	ctx  context.Context
	data []byte
	pos  int
}

func (r *contextBytesReader) Read(p []byte) (int, error) {
	if err := contextCause(r.ctx); err != nil {
		return 0, err
	}
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	avail := r.data[r.pos:]
	if len(avail) > 64<<10 {
		avail = avail[:64<<10]
	}
	n := copy(p, avail)
	r.pos += n
	return n, nil
}

// StrictDecode rejects duplicate object members as well as unknown fields and
// trailing content within MaxFrame. Last-key-wins would make validation and
// model audits disagree.
func StrictDecode(data []byte, out any) error {
	return StrictDecodeWithLimit(data, out, MaxFrame)
}

// StrictDecodeWithLimit applies StrictDecode under a caller-configured byte
// limit that must lie within [HardMinFrame, HardMaxFrame]; other limits fail
// with ErrConfig.
func StrictDecodeWithLimit(data []byte, out any, maxBytes int) error {
	if err := validFrameLimit(maxBytes); err != nil {
		return err
	}
	return strictDecode(context.Background(), data, maxBytes, 0, out)
}

// StrictDecodeContext applies StrictDecode within MaxFrame while honoring ctx
// cancellation during validation and decoding.
func StrictDecodeContext(ctx context.Context, data []byte, out any) error {
	return strictDecode(ctx, data, MaxFrame, 0, out)
}

// StrictDecodeLimitContext applies strict JSON validation and decoding within
// limit bytes while honoring ctx cancellation. For expanded ingestion
// (limit > MaxFrame), it enforces a value-count ceiling returning ErrValues.
func StrictDecodeLimitContext(ctx context.Context, data []byte, limit int, out any) error {
	maxValues := 0
	if limit > MaxFrame {
		maxValues = maxJSONValues
	}
	return strictDecode(ctx, data, limit, maxValues, out)
}

// strictUnmarshalJSON validates unambiguous JSON syntax (UTF-8, valid UTF-16
// escapes, unique object keys, nesting depth, byte bound, no trailing tokens,
// and exact case-sensitive names for recognized struct fields recursively)
// before unmarshaling into out, while allowing unrelated unknown vendor fields
// in provider responses. A member whose name case-folds to a recognized field
// is still rejected with ErrUnknown.
func strictUnmarshalJSON(data []byte, out any, maxBytes int) error {
	if err := validFrameLimit(maxBytes); err != nil {
		return err
	}
	return strictDecodeMode(context.Background(), data, maxBytes, 0, true, out)
}

func validFrameLimit(maxBytes int) error {
	if maxBytes < HardMinFrame || maxBytes > HardMaxFrame {
		return ErrConfig
	}
	return nil
}

func strictDecode(ctx context.Context, data []byte, limit, maxValues int, out any) error {
	return strictDecodeMode(ctx, data, limit, maxValues, false, out)
}

// strictDecodeMode runs the single strict walk over data. With allowUnknown
// false the walk rejects every unrecognized struct member and the final decode
// disallows unknown fields and keeps numbers as json.Number. With allowUnknown
// true the walk skips unrelated members, rejects case-insensitive near-matches
// of recognized fields, and the final decode uses json.Unmarshal semantics.
func strictDecodeMode(ctx context.Context, data []byte, limit, maxValues int, allowUnknown bool, out any) error {
	if err := contextCause(ctx); err != nil {
		return err
	}
	if limit < 0 || len(data) > limit {
		return ErrSize
	}
	if out == nil || reflect.TypeOf(out).Kind() != reflect.Pointer || reflect.ValueOf(out).IsNil() {
		return ErrDestination
	}
	if !utf8.Valid(data) {
		return ErrUnicode
	}
	if err := validEscapesContext(ctx, data); err != nil {
		return err
	}
	state := strictWalkState{
		ctx:          ctx,
		maxValues:    maxValues,
		allowUnknown: allowUnknown,
		structFields: make(map[reflect.Type]map[string]reflect.Type),
	}
	d := json.NewDecoder(&contextBytesReader{ctx: ctx, data: data})
	d.UseNumber()
	if err := state.walk(d, reflect.TypeOf(out), 0); err != nil {
		if cause := contextCause(ctx); cause != nil {
			return cause
		}
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		if cause := contextCause(ctx); cause != nil {
			return cause
		}
		return ErrTrailing
	}
	if err := contextCause(ctx); err != nil {
		return err
	}
	if allowUnknown {
		if err := json.Unmarshal(data, out); err != nil {
			return err
		}
		return contextCause(ctx)
	}
	d = json.NewDecoder(&contextBytesReader{ctx: ctx, data: data})
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		if cause := contextCause(ctx); cause != nil {
			return cause
		}
		return err
	}
	return contextCause(ctx)
}

type strictWalkState struct {
	ctx          context.Context
	values       int
	maxValues    int
	allowUnknown bool
	structFields map[reflect.Type]map[string]reflect.Type
}

func (s *strictWalkState) countValue() error {
	s.values++
	if s.maxValues > 0 && s.values > s.maxValues {
		return ErrValues
	}
	if s.values&0xff == 0 {
		if err := contextCause(s.ctx); err != nil {
			return err
		}
	}
	return nil
}

func (s *strictWalkState) fieldsFor(typ reflect.Type) (map[string]reflect.Type, error) {
	if cached, ok := s.structFields[typ]; ok {
		return cached, nil
	}
	fields := map[string]reflect.Type{}
	if err := collectExactFields(typ, fields, map[reflect.Type]bool{}); err != nil {
		return nil, err
	}
	s.structFields[typ] = fields
	return fields, nil
}

// unknownMember reports whether an unrecognized struct member must be
// rejected. Strict mode rejects all of them; allowUnknown mode rejects only
// names that case-fold to a recognized field, since encoding/json would
// otherwise bind them case-insensitively.
func (s *strictWalkState) unknownMember(name string, fields map[string]reflect.Type) bool {
	if !s.allowUnknown {
		return true
	}
	for known := range fields {
		if strings.EqualFold(name, known) {
			return true
		}
	}
	return false
}

func unwrapExactType(typ reflect.Type) reflect.Type {
	if typ == nil || typ == rawMessageType {
		return nil
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == rawMessageType || typ == byteSliceType || typ == timeType {
		return nil
	}
	return typ
}

func (s *strictWalkState) walk(d *json.Decoder, typ reflect.Type, depth int) error {
	if err := s.countValue(); err != nil {
		return err
	}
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
	typ = unwrapExactType(typ)
	switch mark {
	case '{':
		var (
			fields   map[string]reflect.Type
			elemType reflect.Type
			isStruct bool
		)
		if typ != nil {
			switch typ.Kind() {
			case reflect.Map:
				if typ.Key().Kind() != reflect.String {
					return ErrDestination
				}
				elemType = typ.Elem()
			case reflect.Struct:
				var ferr error
				fields, ferr = s.fieldsFor(typ)
				if ferr != nil {
					return ferr
				}
				isStruct = true
			}
		}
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
			childType := elemType
			if isStruct {
				var exists bool
				childType, exists = fields[name]
				if !exists && s.unknownMember(name, fields) {
					return ErrUnknown
				}
			}
			if err := s.walk(d, childType, depth+1); err != nil {
				return err
			}
		}
	case '[':
		var elemType reflect.Type
		if typ != nil && (typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array) {
			elemType = typ.Elem()
		}
		for d.More() {
			if err := s.walk(d, elemType, depth+1); err != nil {
				return err
			}
		}
	default:
		return ErrDelimiter
	}
	_, err = d.Token()
	return err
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

// validEscapesContext rejects unpaired UTF-16 surrogates before encoding/json
// replaces them, periodically checking ctx for cancellation.
func validEscapesContext(ctx context.Context, data []byte) error {
	for i := 0; i < len(data); i++ {
		if i&0xffff == 0 {
			if err := contextCause(ctx); err != nil {
				return err
			}
		}
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) || data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return ErrUnicode
		}
		n, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return ErrUnicode
		}
		i += 4
		if n < 0xd800 || n > 0xdfff {
			continue
		}
		if n >= 0xdc00 || i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
			return ErrUnicode
		}
		low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return ErrUnicode
		}
		i += 6
	}
	return nil
}
