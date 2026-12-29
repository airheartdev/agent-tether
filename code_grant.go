package agenttether

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sync"
	"time"
	"unicode/utf8"
)

// ErrGrant reports a program-originated host tool call that falls outside the
// active program grant (unlisted tool, count limit, timeout, schema mismatch,
// or closed grant).
var ErrGrant = fmt.Errorf("%w: program host-tool call outside grant", ErrTool)

// ProgramGrant bounds the host-tool calls a single sandbox program execution
// may issue on behalf of the model call that started it (E4 / HOST-2).
type ProgramGrant struct {
	// Tools maps allowed host tool names to an optional JSON Schema restricting
	// the arguments the program may pass. A nil or zero-length schema omits
	// schema restrictions and permits any valid JSON object; any non-empty
	// schema (including whitespace-only or null bytes) is validated as a JSON
	// Schema object and rejected if malformed.
	Tools map[string]json.RawMessage `json:"tools"`
	// MaxCalls caps the total number of host tool calls this program may issue.
	MaxCalls int `json:"max_calls"`
	// Timeout bounds how long this grant remains valid from program start.
	Timeout time.Duration `json:"timeout"`
}

func (g ProgramGrant) clone() ProgramGrant {
	out := ProgramGrant{MaxCalls: g.MaxCalls, Timeout: g.Timeout}
	if len(g.Tools) > 0 {
		out.Tools = make(map[string]json.RawMessage, len(g.Tools))
		for k, v := range g.Tools {
			out.Tools[k] = bytes.Clone(v)
		}
	}
	return out
}

// compiledToolGrant holds the precompiled, immutable schema state for one tool
// in a ProgramGrant. When schema is nil and compileErr is nil, any valid JSON
// object is permitted.
type compiledToolGrant struct {
	schema     *compiledSchemaNode
	compileErr error
}

// compiledGrant is an immutable, prevalidated and precompiled ProgramGrant.
type compiledGrant struct {
	tools    map[string]compiledToolGrant
	maxCalls int
	timeout  time.Duration
}

// compiledSchemaNode is an immutable, precompiled JSON Schema node whose
// regexes, exact decimal bounds, and normalized const/enum values are prepared
// once so runtime authorization performs no recompilation or re-marshaling.
type compiledSchemaNode struct {
	hasType                     bool
	typ                         string
	hasConst                    bool
	constVal                    any
	hasEnum                     bool
	enumVals                    []any
	hasMinLen                   bool
	minLen                      int
	hasMaxLen                   bool
	maxLen                      int
	pattern                     *regexp.Regexp
	minimum                     *exactDecimal
	maximum                     *exactDecimal
	hasMinItems                 bool
	minItems                    int
	hasMaxItems                 bool
	maxItems                    int
	items                       *compiledSchemaNode
	required                    []string
	properties                  map[string]*compiledSchemaNode
	hasAdditionalProperties     bool
	additionalPropertiesAllowed bool
	additionalPropertiesSchema  *compiledSchemaNode
}

// ValidateGrant checks that grant is well-formed, references only declared
// non-local host tools, and stays within program count and timeout ceilings.
func ValidateGrant(grant ProgramGrant, declaredTools []Definition, localTools map[string]bool, programTimeout time.Duration) error {
	_, err := compileGrant(grant, declaredTools, localTools, programTimeout)
	return err
}

func compileGrant(grant ProgramGrant, declaredTools []Definition, localTools map[string]bool, programTimeout time.Duration) (*compiledGrant, error) {
	if grant.MaxCalls < 0 || grant.MaxCalls > MaxProgramToolCallsPerExec {
		return nil, fmt.Errorf("grant max_calls %d: %w", grant.MaxCalls, ErrConfig)
	}
	if grant.MaxCalls == 0 && len(grant.Tools) == 0 {
		return &compiledGrant{}, nil
	}
	if grant.Timeout < time.Millisecond || (programTimeout > 0 && grant.Timeout > programTimeout) {
		return nil, fmt.Errorf("grant timeout %v is not between 1ms and the program timeout %v: %w", grant.Timeout, programTimeout, ErrConfig)
	}
	compiledTools := make(map[string]compiledToolGrant, len(grant.Tools))
	for name, rawSchema := range grant.Tools {
		if !toolPattern.MatchString(name) {
			return nil, fmt.Errorf("grant tool %q: %w", name, ErrConfig)
		}
		if localTools[name] || IsKnownLocalTool(name) {
			return nil, fmt.Errorf("grant cannot include local tool %q: %w", name, ErrConfig)
		}
		if !slices.ContainsFunc(declaredTools, func(d Definition) bool { return d.Name == name }) {
			return nil, fmt.Errorf("grant tool %q not declared in input tools: %w", name, ErrConfig)
		}
		if len(rawSchema) > 0 {
			node, err := compileSchemaDefinition(rawSchema)
			if err != nil {
				return nil, fmt.Errorf("grant schema for %q: %w", name, err)
			}
			compiledTools[name] = compiledToolGrant{schema: node}
		} else {
			compiledTools[name] = compiledToolGrant{}
		}
	}
	return &compiledGrant{
		tools:    compiledTools,
		maxCalls: grant.MaxCalls,
		timeout:  grant.Timeout,
	}, nil
}

type activeGrant struct {
	mu            sync.Mutex
	modelCallID   string
	programID     string
	tools         map[string]compiledToolGrant
	maxCalls      int
	usedCalls     int
	deadline      time.Time
	closed        bool
	programExited bool
	closedCh      chan struct{}

	// Unexported test hooks (nil in production) for deterministic concurrency
	// and cancellation testing outside g.mu.
	testOnValidateStep func()
	testBeforeCommit   func()
}

func newActiveGrantCompiled(modelCallID, programID string, compiled *compiledGrant, started time.Time) *activeGrant {
	ag := &activeGrant{
		modelCallID: modelCallID,
		programID:   programID,
		closedCh:    make(chan struct{}),
	}
	if compiled == nil {
		return ag
	}
	ag.tools = compiled.tools
	ag.maxCalls = compiled.maxCalls
	if compiled.timeout > 0 {
		ag.deadline = started.Add(compiled.timeout)
	}
	return ag
}

func newActiveGrant(modelCallID, programID string, g ProgramGrant, started time.Time) *activeGrant {
	cloned := g.clone()
	compiled := &compiledGrant{
		maxCalls: cloned.MaxCalls,
		timeout:  cloned.Timeout,
	}
	if len(cloned.Tools) > 0 {
		compiled.tools = make(map[string]compiledToolGrant, len(cloned.Tools))
		for name, rawSchema := range cloned.Tools {
			if len(rawSchema) > 0 {
				node, err := compileSchemaDefinition(rawSchema)
				if err != nil {
					// Fail closed on direct Authorize even if ValidateGrant was bypassed.
					compiled.tools[name] = compiledToolGrant{compileErr: err}
				} else {
					compiled.tools[name] = compiledToolGrant{schema: node}
				}
			} else {
				compiled.tools[name] = compiledToolGrant{}
			}
		}
	}
	return newActiveGrantCompiled(modelCallID, programID, compiled, started)
}

func (g *activeGrant) closeLocked() {
	if !g.closed {
		g.closed = true
		if g.closedCh != nil {
			close(g.closedCh)
		}
	}
}

func (g *activeGrant) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.closeLocked()
	g.mu.Unlock()
}

func (g *activeGrant) CloseForProgramExit() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.programExited = true
	g.closeLocked()
	g.mu.Unlock()
}

func (g *activeGrant) IsProgramExited() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.programExited
}

func (g *activeGrant) Deadline() time.Time {
	if g == nil {
		return time.Time{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.deadline
}

// ended returns why the grant no longer covers a call of a program whose calls
// run under ctx: the cancellation of ctx, ErrTeardown when the program exited,
// or ErrGrant when the grant closed or ran out. It is nil while it covers one.
// cancelled is true for the first two, where the call is cancelled and not
// refused.
func (g *activeGrant) ended(ctx context.Context, now time.Time) (cause error, cancelled bool) {
	if g == nil {
		return ErrGrant, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if cause := context.Cause(ctx); cause != nil {
		return cause, true
	}
	if g.programExited {
		return ErrTeardown, true
	}
	if g.closed || (!g.deadline.IsZero() && now.After(g.deadline)) {
		return ErrGrant, false
	}
	return nil, false
}

func (g *activeGrant) Authorize(name string, args json.RawMessage, now time.Time) error {
	return g.AuthorizeContext(context.Background(), name, args, now)
}

// AuthorizeContext checks grant authority, validates arguments cancellably
// outside g.mu using precompiled schemas, and atomically rechecks authority
// before debiting the grant call count.
func (g *activeGrant) AuthorizeContext(ctx context.Context, name string, args json.RawMessage, now time.Time) error {
	if g == nil {
		return ErrGrant
	}
	if ctx == nil {
		ctx = context.Background()
	}
	startWall := time.Now()

	// Phase 1: fast O(1) authority precheck under g.mu; release before any
	// JSON decoding or schema validation so exit revocation never blocks.
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return ErrGrant
	}
	if err := context.Cause(ctx); err != nil {
		g.mu.Unlock()
		return err
	}
	if g.maxCalls <= 0 || g.usedCalls >= g.maxCalls {
		g.mu.Unlock()
		return ErrGrant
	}
	if !g.deadline.IsZero() && now.After(g.deadline) {
		g.mu.Unlock()
		return ErrGrant
	}
	toolGrant, ok := g.tools[name]
	if !ok {
		g.mu.Unlock()
		return ErrGrant
	}
	if toolGrant.compileErr != nil {
		g.mu.Unlock()
		return fmt.Errorf("%w: %w", ErrGrant, toolGrant.compileErr)
	}
	deadline := g.deadline
	closedCh := g.closedCh
	schema := toolGrant.schema
	onStep := g.testOnValidateStep
	beforeCommit := g.testBeforeCommit
	g.mu.Unlock()

	// Phase 2: cancellable single-pass strict decode and precompiled schema
	// check outside g.mu.
	state := &schemaCheckState{
		ctx:      ctx,
		closedCh: closedCh,
		onStep:   onStep,
	}
	if !deadline.IsZero() {
		state.hasExpiry = true
		state.expiry = startWall.Add(deadline.Sub(now))
	}
	value, err := strictDecodeGrantValue(state, args)
	if err != nil {
		if state.canceledErr != nil {
			return state.canceledErr
		}
		return fmt.Errorf("%w: invalid arguments JSON: %w", ErrGrant, err)
	}
	if _, ok := value.(map[string]any); !ok {
		return fmt.Errorf("%w: invalid arguments JSON: arguments must be a JSON object", ErrGrant)
	}
	if schema != nil {
		if err := schema.check(state, value); err != nil {
			if state.canceledErr != nil {
				return state.canceledErr
			}
			return fmt.Errorf("%w: %w", ErrGrant, err)
		}
	}
	if beforeCommit != nil {
		beforeCommit()
	}

	// Phase 3: atomically recheck authority, context, deadline, and budget
	// under g.mu before debiting the grant.
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return ErrGrant
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if g.maxCalls <= 0 || g.usedCalls >= g.maxCalls {
		return ErrGrant
	}
	recheckNow := now.Add(time.Since(startWall))
	if !g.deadline.IsZero() && recheckNow.After(g.deadline) {
		return ErrGrant
	}
	g.usedCalls++
	return nil
}

type schemaCheckState struct {
	ctx         context.Context
	closedCh    <-chan struct{}
	hasExpiry   bool
	expiry      time.Time
	steps       int
	canceledErr error
	onStep      func()
}

func (s *schemaCheckState) checkCanceled() error {
	if s.canceledErr != nil {
		return s.canceledErr
	}
	if s.onStep != nil {
		s.onStep()
	}
	select {
	case <-s.closedCh:
		s.canceledErr = ErrGrant
		return ErrGrant
	case <-s.ctx.Done():
		s.canceledErr = context.Cause(s.ctx)
		return s.canceledErr
	default:
	}
	s.steps++
	if s.hasExpiry && (s.steps&63 == 0 || s.onStep != nil) && time.Now().After(s.expiry) {
		s.canceledErr = ErrGrant
		return ErrGrant
	}
	return nil
}

func (s *schemaCheckState) checkCanceledForce() error {
	if err := s.checkCanceled(); err != nil {
		return err
	}
	if s.hasExpiry && time.Now().After(s.expiry) {
		s.canceledErr = ErrGrant
		return ErrGrant
	}
	return nil
}

func strictDecodeGrantValue(state *schemaCheckState, data []byte) (any, error) {
	if len(data) > MaxFrame {
		return nil, ErrSize
	}
	if err := state.checkCanceled(); err != nil {
		return nil, err
	}
	if !utf8.Valid(data) {
		return nil, ErrUnicode
	}
	if err := validEscapesContext(state.ctx, data); err != nil {
		if err == ErrUnicode {
			return nil, ErrUnicode
		}
		if cerr := state.checkCanceled(); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	if err := state.checkCanceled(); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	val, err := decodeUniqueJSONValue(state, d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrTrailing
	}
	return val, nil
}

func decodeUniqueJSONValue(state *schemaCheckState, d *json.Decoder, depth int) (any, error) {
	if depth > 128 {
		return nil, ErrDepth
	}
	if err := state.checkCanceled(); err != nil {
		return nil, err
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	mark, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	if depth >= 128 {
		return nil, ErrDepth
	}
	switch mark {
	case '{':
		obj := make(map[string]any)
		for d.More() {
			if err := state.checkCanceled(); err != nil {
				return nil, err
			}
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			name, ok := key.(string)
			if !ok {
				return nil, ErrDuplicate
			}
			if _, exists := obj[name]; exists {
				return nil, ErrDuplicate
			}
			elem, err := decodeUniqueJSONValue(state, d, depth+1)
			if err != nil {
				return nil, err
			}
			obj[name] = elem
		}
		end, err := d.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := end.(json.Delim); !ok || endDelim != '}' {
			return nil, ErrDelimiter
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for d.More() {
			elem, err := decodeUniqueJSONValue(state, d, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		end, err := d.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := end.(json.Delim); !ok || endDelim != ']' {
			return nil, ErrDelimiter
		}
		return arr, nil
	default:
		return nil, ErrDelimiter
	}
}

func compileSchemaDefinition(raw json.RawMessage) (*compiledSchemaNode, error) {
	var schema map[string]any
	if err := StrictDecode(raw, &schema); err != nil || schema == nil {
		return nil, fmt.Errorf("schema must be a JSON object: %w", ErrConfig)
	}
	return compileSchemaNode(schema, 0)
}

func compileSchemaNode(schema map[string]any, depth int) (*compiledSchemaNode, error) {
	if schema == nil {
		return nil, fmt.Errorf("schema node must be a JSON object: %w", ErrConfig)
	}
	if depth > 128 {
		return nil, fmt.Errorf("schema nesting exceeds limit: %w", ErrConfig)
	}
	node := &compiledSchemaNode{}
	for key, val := range schema {
		switch key {
		case "title", "description":
			if _, ok := val.(string); !ok {
				return nil, fmt.Errorf("schema %q must be a string: %w", key, ErrConfig)
			}
		case "type":
			typ, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("schema type must be a string: %w", ErrConfig)
			}
			switch typ {
			case "null", "boolean", "string", "number", "integer", "array", "object":
			default:
				return nil, fmt.Errorf("unsupported schema type %q: %w", typ, ErrConfig)
			}
			node.hasType = true
			node.typ = typ
		case "const":
			// Any valid JSON value is permitted; pre-normalize exact decimals once.
			node.hasConst = true
			node.constVal = normalizeExactJSONValue(val)
		case "enum":
			arr, ok := val.([]any)
			if !ok || len(arr) == 0 {
				return nil, fmt.Errorf("schema enum must be a non-empty array: %w", ErrConfig)
			}
			norm := make([]any, len(arr))
			for i, elem := range arr {
				norm[i] = normalizeExactJSONValue(elem)
			}
			node.hasEnum = true
			node.enumVals = norm
		case "minLength":
			n, ok := schemaInt(val)
			if !ok || n < 0 {
				return nil, fmt.Errorf("schema minLength must be a non-negative integer: %w", ErrConfig)
			}
			node.hasMinLen, node.minLen = true, n
		case "maxLength":
			n, ok := schemaInt(val)
			if !ok || n < 0 {
				return nil, fmt.Errorf("schema maxLength must be a non-negative integer: %w", ErrConfig)
			}
			node.hasMaxLen, node.maxLen = true, n
		case "pattern":
			p, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("schema pattern must be a string: %w", ErrConfig)
			}
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("invalid schema pattern: %w", ErrConfig)
			}
			node.pattern = re
		case "minimum":
			d, ok := schemaDecimal(val)
			if !ok {
				return nil, fmt.Errorf("schema minimum must be a number: %w", ErrConfig)
			}
			node.minimum = d
		case "maximum":
			d, ok := schemaDecimal(val)
			if !ok {
				return nil, fmt.Errorf("schema maximum must be a number: %w", ErrConfig)
			}
			node.maximum = d
		case "minItems":
			n, ok := schemaInt(val)
			if !ok || n < 0 {
				return nil, fmt.Errorf("schema minItems must be a non-negative integer: %w", ErrConfig)
			}
			node.hasMinItems, node.minItems = true, n
		case "maxItems":
			n, ok := schemaInt(val)
			if !ok || n < 0 {
				return nil, fmt.Errorf("schema maxItems must be a non-negative integer: %w", ErrConfig)
			}
			node.hasMaxItems, node.maxItems = true, n
		case "items":
			sub, ok := val.(map[string]any)
			if !ok || sub == nil {
				return nil, fmt.Errorf("schema items must be a schema object: %w", ErrConfig)
			}
			compiled, err := compileSchemaNode(sub, depth+1)
			if err != nil {
				return nil, err
			}
			node.items = compiled
		case "required":
			req, ok := val.([]any)
			if !ok {
				return nil, fmt.Errorf("schema required must be an array of strings: %w", ErrConfig)
			}
			names := make([]string, len(req))
			for i, elem := range req {
				s, ok := elem.(string)
				if !ok {
					return nil, fmt.Errorf("schema required elements must be strings: %w", ErrConfig)
				}
				names[i] = s
			}
			node.required = names
		case "properties":
			props, ok := val.(map[string]any)
			if !ok || props == nil {
				return nil, fmt.Errorf("schema properties must be an object: %w", ErrConfig)
			}
			compiledProps := make(map[string]*compiledSchemaNode, len(props))
			for propName, propVal := range props {
				sub, ok := propVal.(map[string]any)
				if !ok || sub == nil {
					return nil, fmt.Errorf("schema property %q must be a schema object: %w", propName, ErrConfig)
				}
				compiled, err := compileSchemaNode(sub, depth+1)
				if err != nil {
					return nil, err
				}
				compiledProps[propName] = compiled
			}
			node.properties = compiledProps
		case "additionalProperties":
			switch ap := val.(type) {
			case bool:
				node.hasAdditionalProperties = true
				node.additionalPropertiesAllowed = ap
			case map[string]any:
				if ap == nil {
					return nil, fmt.Errorf("schema additionalProperties cannot be null: %w", ErrConfig)
				}
				compiled, err := compileSchemaNode(ap, depth+1)
				if err != nil {
					return nil, err
				}
				node.hasAdditionalProperties = true
				node.additionalPropertiesSchema = compiled
			default:
				return nil, fmt.Errorf("schema additionalProperties must be a boolean or schema object: %w", ErrConfig)
			}
		default:
			return nil, fmt.Errorf("unsupported schema keyword %q: %w", key, ErrConfig)
		}
	}
	if node.hasMinLen && node.hasMaxLen && node.minLen > node.maxLen {
		return nil, fmt.Errorf("schema minLength %d exceeds maxLength %d: %w", node.minLen, node.maxLen, ErrConfig)
	}
	if node.hasMinItems && node.hasMaxItems && node.minItems > node.maxItems {
		return nil, fmt.Errorf("schema minItems %d exceeds maxItems %d: %w", node.minItems, node.maxItems, ErrConfig)
	}
	if node.minimum != nil && node.maximum != nil && node.minimum.cmp(node.maximum) > 0 {
		return nil, fmt.Errorf("schema minimum exceeds maximum: %w", ErrConfig)
	}
	return node, nil
}

func (n *compiledSchemaNode) check(state *schemaCheckState, val any) error {
	if err := state.checkCanceled(); err != nil {
		return err
	}
	if n.hasConst {
		eq, err := equalNormalizedJSON(state, n.constVal, val)
		if err != nil {
			return err
		}
		if !eq {
			return fmt.Errorf("value does not match const")
		}
	}
	if n.hasEnum {
		matched := false
		for _, candidate := range n.enumVals {
			eq, err := equalNormalizedJSON(state, candidate, val)
			if err != nil {
				return err
			}
			if eq {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("value not in enum")
		}
	}
	if n.hasType && !matchesJSONType(n.typ, val) {
		return fmt.Errorf("expected type %s", n.typ)
	}
	switch x := val.(type) {
	case string:
		if n.hasMinLen || n.hasMaxLen {
			runeCount := utf8.RuneCountInString(x)
			if n.hasMinLen && runeCount < n.minLen {
				return fmt.Errorf("string shorter than minLength %d", n.minLen)
			}
			if n.hasMaxLen && runeCount > n.maxLen {
				return fmt.Errorf("string longer than maxLength %d", n.maxLen)
			}
		}
		if n.pattern != nil {
			if err := state.checkCanceledForce(); err != nil {
				return err
			}
			if !n.pattern.MatchString(x) {
				return fmt.Errorf("string does not match pattern")
			}
		}
	case json.Number:
		if n.minimum != nil || n.maximum != nil {
			vd, ok := parseExactDecimal(x.String())
			if !ok {
				return fmt.Errorf("invalid number")
			}
			if n.minimum != nil && vd.cmp(n.minimum) < 0 {
				return fmt.Errorf("number below minimum")
			}
			if n.maximum != nil && vd.cmp(n.maximum) > 0 {
				return fmt.Errorf("number above maximum")
			}
		}
	case []any:
		if n.hasMinItems && len(x) < n.minItems {
			return fmt.Errorf("array shorter than minItems %d", n.minItems)
		}
		if n.hasMaxItems && len(x) > n.maxItems {
			return fmt.Errorf("array longer than maxItems %d", n.maxItems)
		}
		if n.items != nil {
			for _, elem := range x {
				if err := n.items.check(state, elem); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		for _, key := range n.required {
			if err := state.checkCanceled(); err != nil {
				return err
			}
			if _, exists := x[key]; !exists {
				return fmt.Errorf("missing required property %q", key)
			}
		}
		restrictAdditional := n.hasAdditionalProperties && (n.additionalPropertiesSchema != nil || !n.additionalPropertiesAllowed)
		if !restrictAdditional {
			for key, sub := range n.properties {
				v, exists := x[key]
				if !exists {
					continue
				}
				if err := sub.check(state, v); err != nil {
					if state.canceledErr != nil {
						return err
					}
					return fmt.Errorf("property %q: %w", key, err)
				}
			}
		} else {
			for key, v := range x {
				if err := state.checkCanceled(); err != nil {
					return err
				}
				if sub, exists := n.properties[key]; exists {
					if err := sub.check(state, v); err != nil {
						if state.canceledErr != nil {
							return err
						}
						return fmt.Errorf("property %q: %w", key, err)
					}
				} else if n.additionalPropertiesSchema != nil {
					if err := n.additionalPropertiesSchema.check(state, v); err != nil {
						if state.canceledErr != nil {
							return err
						}
						return fmt.Errorf("additional property %q: %w", key, err)
					}
				} else {
					return fmt.Errorf("additional property %q not allowed", key)
				}
			}
		}
	}
	return nil
}

// equalNormalizedJSON compares a pre-normalized schema value (produced by
// normalizeExactJSONValue) against a raw decoded JSON value (from
// strictDecodeGrantValue) with exact decimal semantics and cooperative
// cancellation.
func equalNormalizedJSON(state *schemaCheckState, norm, val any) (bool, error) {
	if err := state.checkCanceled(); err != nil {
		return false, err
	}
	switch nv := norm.(type) {
	case nil:
		return val == nil, nil
	case bool:
		rv, ok := val.(bool)
		return ok && rv == nv, nil
	case string:
		rv, ok := val.(string)
		return ok && rv == nv, nil
	case json.Number:
		rv, ok := val.(json.Number)
		if !ok {
			return false, nil
		}
		canon, ok := canonicalNumber(rv.String())
		return ok && canon == string(nv), nil
	case []any:
		rs, ok := val.([]any)
		if !ok || len(rs) != len(nv) {
			return false, nil
		}
		for i := range nv {
			eq, err := equalNormalizedJSON(state, nv[i], rs[i])
			if err != nil || !eq {
				return false, err
			}
		}
		return true, nil
	case map[string]any:
		rm, ok := val.(map[string]any)
		if !ok || len(rm) != len(nv) {
			return false, nil
		}
		for k, nElem := range nv {
			rElem, exists := rm[k]
			if !exists {
				return false, nil
			}
			eq, err := equalNormalizedJSON(state, nElem, rElem)
			if err != nil || !eq {
				return false, err
			}
		}
		return true, nil
	default:
		return false, nil
	}
}

func matchesJSONType(want string, val any) bool {
	switch want {
	case "null":
		return val == nil
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "number":
		_, ok := val.(json.Number)
		return ok
	case "integer":
		num, ok := val.(json.Number)
		if !ok {
			return false
		}
		d, ok := parseExactDecimal(num.String())
		return ok && d.isInt()
	default:
		return false
	}
}

func schemaInt(v any) (int, bool) {
	d, ok := schemaDecimal(v)
	if !ok {
		return 0, false
	}
	return d.toInt()
}

func schemaDecimal(v any) (*exactDecimal, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return nil, false
	}
	return parseExactDecimal(num.String())
}
