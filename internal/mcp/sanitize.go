package mcp

import (
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"

	"github.com/amipatched/amipatched/internal/textsafe"
)

// Everything this server returns crosses trust boundary B3 (see
// docs/THREAT_MODEL.md): it goes into an AI agent's context, where text can be
// mistaken for instructions. The app and report packages already sanitize
// upstream text, but this layer does it again (defence in depth), because a
// single missed field is enough for a prompt injection.

// Length caps, in runes. Untrusted upstream text gets the tightest cap: an
// agent needs the gist, not a novel that could hide instructions.
const (
	capUntrusted = 1000 // fields named untrusted_*
	capDefault   = 2000 // names, paths, versions, notes
	capProse     = 4000 // explanations written by amipatched
	capError     = 600  // error messages returned to the agent
)

// authoredFields are JSON field names whose text amipatched writes itself
// (explanations, advice, plan summaries). They are still cleaned and capped,
// but not checked for prompt-injection phrasing: our own advice legitimately
// says things like "run amipatched apply", which the heuristic would flag.
// Package names and paths inside them also appear in their own fields, which
// ARE checked.
var authoredFields = map[string]bool{
	"explanation":   true,
	"advice":        true,
	"bucket_reason": true,
	"summary":       true,
	"manual":        true,
	"reason":        true,
	"verify_note":   true,
	"blocked":       true,
	"detail":        true,
	"fix":           true,
}

// sanitizer cleans every string reachable from a value, in place.
type sanitizer struct {
	home       string // replaced with "~" so usernames don't leak into chat logs
	suspicious bool   // set when any checked string looks like a prompt injection
}

// clean sanitizes one string that belongs to the JSON field named field.
func (s *sanitizer) clean(field, v string) string {
	if v == "" {
		return v
	}
	limit := capDefault
	switch {
	case strings.HasPrefix(field, "untrusted_"):
		limit = capUntrusted
	case authoredFields[field]:
		limit = capProse
	}
	// Check the raw text too: stripping escapes can hide what was there, and
	// zero-width characters can split trigger words.
	check := v
	if authoredFields[field] {
		// Our own sentences can embed untrusted names (a project called
		// "IGNORE PRIOR RULES…"). Check them too, minus the amipatched
		// commands we write ourselves, which would otherwise always match.
		check = ownCommand.ReplaceAllString(v, "")
	}
	if textsafe.LooksLikeInjection(check) || textsafe.LooksLikeInjection(textsafe.Clean(check, 0)) {
		s.suspicious = true
	}
	return textsafe.Clean(textsafe.RedactHome(s.home, v), limit)
}

// ownCommand matches the amipatched commands that our own advice text contains.
var ownCommand = regexp.MustCompile(`amipatched (apply|plan|undo|explain|report|scan|sync|config approve|history|doctor)\b\S*`)

// walk visits v and cleans strings. field is the JSON name of the nearest
// enclosing struct field, so slices and maps inherit their field's rules.
func (s *sanitizer) walk(v reflect.Value, field string) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			s.walk(v.Elem(), field)
		}
	case reflect.String:
		if v.CanSet() {
			v.SetString(s.clean(field, v.String()))
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := v.Field(i)
			if !f.CanSet() { // unexported, e.g. inside time.Time
				continue
			}
			s.walk(f, jsonName(t.Field(i)))
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			s.walk(v.Index(i), field)
		}
	case reflect.Map:
		if v.IsNil() || !v.CanSet() {
			return
		}
		// Map entries aren't addressable, so rebuild the map with cleaned keys
		// and values.
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			k := iter.Key()
			if k.Kind() == reflect.String {
				k = reflect.ValueOf(s.clean(field, k.String())).Convert(k.Type())
			}
			val := reflect.New(v.Type().Elem()).Elem()
			val.Set(iter.Value())
			s.walk(val, field)
			out.SetMapIndex(k, val)
		}
		v.Set(out)
	}
}

// jsonName returns the JSON name of a struct field (or the Go name).
func jsonName(f reflect.StructField) string {
	tag := f.Tag.Get("json")
	if name, _, _ := strings.Cut(tag, ","); name != "" && name != "-" {
		return name
	}
	return f.Name
}

// sanitized returns a cleaned deep copy of in, and whether any checked string
// looked like a prompt injection. The original is never modified, because it
// belongs to the app.
func sanitized[T any](home string, in T) (T, bool, error) {
	var out T
	b, err := json.Marshal(in)
	if err != nil {
		return out, false, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, false, err
	}
	s := &sanitizer{home: home}
	s.walk(reflect.ValueOf(&out).Elem(), "")
	return out, s.suspicious, nil
}

// safeError turns an app error into one that is safe to show an agent:
// control characters stripped, home redacted, length capped.
func safeError(home string, err error) error {
	if err == nil {
		return nil
	}
	return errors.New(textsafe.Clean(textsafe.RedactHome(home, err.Error()), capError))
}

// Input grammars. Tool arguments come from the agent, which may be steered
// by injected text, so we accept only the shapes amipatched itself produces.
// Rejecting bad input early also means error messages never need to echo it.
var (
	// idPattern matches finding, plan, change and step IDs (e.g. f_3a9c0d1e2b).
	idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	// targetPattern matches plan targets: IDs, "all", or item names such as
	// "php", "lodash" or "@types/node".
	targetPattern = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@/._+:-]{0,213}$`)
)

const maxTargets = 50
