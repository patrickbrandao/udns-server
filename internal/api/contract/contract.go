package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Contract is a contract without errors.
type Contract struct {
	// Operations has every operation, by path and method.
	Operations []*Operation
	// Codes has every code of an error, in the order of the contract.
	Codes []Code

	codes    map[string]Code
	base     string // path of the server
	unrouted map[int]*response
}

// Code is a code of an error: x-problem-codes.
type Code struct {
	Code    string
	Status  int
	Unknown bool     // nobody knows whether the change was made; with any other code, it was not
	Fields  []string // the fields that the error has besides the ones that all have
}

// Operation is a method of a path.
type Operation struct {
	ID, Method, Path string
	// Phase is the one of specs/PLAN.md that brings the operation.
	Phase       string
	MinimumRole Role
	// Session, Token and AcmeToken say which credentials the operation takes. AcmeToken is a token
	// restricted to ACME challenges. An operation with the minimum role None takes any, and none.
	Session, Token, AcmeToken bool
	// TemporaryPassword: the operation is open to a session whose password is temporary.
	TemporaryPassword bool
	// RenewsSession: the operation counts as use of the session.
	RenewsSession bool
	// ManageKeys: API/MCP tokens require the opt-in manage_keys capability (specs/020, D-0071).
	ManageKeys bool
	// ExportPrivateKeys: API/MCP tokens require the opt-in export_private_keys capability (specs/020, D-0071).
	ExportPrivateKeys bool
	// ReauthRequired: web sessions require recent password confirmation via POST /session/reauthenticate (specs/020, D-0071).
	ReauthRequired bool

	request    *schema
	showSecret bool
	parameters map[string]*parameter // by place and name, such as "header If-Match"
	responses  map[int]*response
}

type parameter struct {
	required bool
	schema   *schema
}

type response struct {
	codes      []string
	headers    map[string]*parameter
	content    *schema // nil without a body
	mediaTypes []string
}

// Role is the least role that an operation asks for, or the one that somebody has.
type Role string

// Roles, from the least to the greatest.
const (
	None          Role = "none"
	Any           Role = "any"
	Viewer        Role = "viewer"
	Editor        Role = "editor"
	Administrator Role = "administrator"
)

var roles = []Role{None, Any, Viewer, Editor, Administrator}

// problemFields are the fields that every error has.
var problemFields = []string{"code", "detail", "status", "title", "type"}

const (
	jsonType    = "application/json"
	problemType = "application/problem+json"
	ndjsonType  = "application/x-ndjson"
	csvType     = "text/csv"
	plainType   = "text/plain"
	pemType     = "application/x-pem-file"
)

var exportMediaTypes = []string{ndjsonType, csvType, plainType, pemType}

// loader reads the document, and gathers everything that is wrong in it.
type loader struct {
	doc     map[string]any
	errs    []error
	schemas map[string]*schema // by place; nil while it is being read
	out     *Contract
}

// Load reads a contract in JSON. The error has everything that is wrong in it, one line for each.
func Load(data []byte) (*Contract, error) {
	doc, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("the contract is not valid JSON: %w", err)
	}
	root, _ := doc.(map[string]any)
	return read(root)
}

func read(root map[string]any) (*Contract, error) {
	l := &loader{
		doc: root, schemas: map[string]*schema{},
		out: &Contract{codes: map[string]Code{}, unrouted: map[int]*response{}},
	}
	l.only(root, "#", "openapi", "info", "servers", "tags", "paths", "components", "x-problem-codes")
	if root["openapi"] != "3.1.0" {
		l.fail("#/openapi", "must be 3.1.0")
	}
	l.need(l.member(root, "#", "info"), "#/info", []string{"title", "version", "description"}, "license")
	l.server()
	l.problemCodes()
	l.components()
	tags := l.tags()
	l.paths(tags)
	l.unused()
	if len(l.errs) > 0 {
		return nil, errors.Join(l.errs...)
	}
	return l.out, nil
}

// decode reads one JSON value, and keeps its numbers as they are written.
func decode(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var v any
	if err := decoder.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("there is something after the value")
	}
	return v, nil
}

func (l *loader) fail(at, format string, args ...any) {
	l.report(fmt.Errorf("%s: %s", at, fmt.Sprintf(format, args...)))
}

// report keeps an error, once: what several operations refer to is read for each one.
func (l *loader) report(err error) {
	if !slices.ContainsFunc(l.errs, func(e error) bool { return e.Error() == err.Error() }) {
		l.errs = append(l.errs, err)
	}
}

// only refuses the members of an object that are not in the list.
func (l *loader) only(raw map[string]any, at string, names ...string) {
	for _, name := range slices.Sorted(maps.Keys(raw)) {
		if !slices.Contains(names, name) {
			l.fail(at, "%s is not expected here", name)
		}
	}
}

// need refuses an object without the members required, and with others than those and the optional ones.
func (l *loader) need(raw map[string]any, at string, required []string, optional ...string) {
	l.only(raw, at, append(slices.Clone(required), optional...)...)
	for _, name := range required {
		if v, ok := raw[name]; !ok || v == "" {
			l.fail(at, "%s is missing", name)
		}
	}
}

// member returns a member that is an object, or nil.
func (l *loader) member(raw map[string]any, at, name string) map[string]any {
	v, ok := raw[name].(map[string]any)
	if !ok && raw[name] != nil {
		l.fail(at+"/"+name, "must be an object")
	}
	return v
}

// texts returns a list of texts, without repetition.
func (l *loader) texts(v any, at string) []string {
	if v == nil {
		return nil
	}
	list, ok := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		text, isText := item.(string)
		if ok = ok && isText && !slices.Contains(out, text); ok {
			out = append(out, text)
		}
	}
	if !ok {
		l.fail(at, "must be a list of texts, without repetition")
	}
	return out
}

// flag returns an extension that is true, false or absent.
func (l *loader) flag(raw map[string]any, at, name string, absent bool) bool {
	v, ok := raw[name]
	if !ok {
		return absent
	}
	if v != !absent {
		l.fail(at, "%s is %t, or is not there", name, !absent)
	}
	return !absent
}

// follow returns what a reference leads to, in the given section of components, and where it is.
func (l *loader) follow(raw map[string]any, at, section string) (target map[string]any, where string) {
	ref, _ := raw["$ref"].(string)
	name, ok := strings.CutPrefix(ref, "#/components/"+section+"/")
	components, _ := l.doc["components"].(map[string]any)
	all, _ := components[section].(map[string]any)
	target, found := all[name].(map[string]any)
	if !ok || !found {
		l.fail(at, "the reference %q leads nowhere in components/%s", ref, section)
		return nil, ""
	}
	return target, ref
}

// resolve returns the object, or what it refers to.
func (l *loader) resolve(v any, at, section string) (target map[string]any, where string) {
	raw, ok := v.(map[string]any)
	if !ok {
		l.fail(at, "must be an object")
		return nil, at
	}
	if _, ok := raw["$ref"]; !ok {
		return raw, at
	}
	l.only(raw, at, "$ref")
	return l.follow(raw, at, section)
}

func (l *loader) server() {
	servers, _ := l.doc["servers"].([]any)
	if len(servers) == 1 {
		if server, ok := servers[0].(map[string]any); ok {
			l.need(server, "#/servers/0", []string{"url"}, "description")
			l.out.base, _ = server["url"].(string)
		}
	}
	if !strings.HasPrefix(l.out.base, "/") || strings.HasSuffix(l.out.base, "/") {
		l.fail("#/servers", "must have one server, whose url is a path without a slash at the end")
	}
}

func (l *loader) tags() map[string]bool {
	out := map[string]bool{}
	list, _ := l.doc["tags"].([]any)
	for i, v := range list {
		at := fmt.Sprintf("#/tags/%d", i)
		tag, _ := v.(map[string]any)
		l.need(tag, at, []string{"name", "description"})
		name, _ := tag["name"].(string)
		out[name] = false
	}
	return out
}

func (l *loader) problemCodes() {
	const at = "#/x-problem-codes"
	list, _ := l.doc["x-problem-codes"].([]any)
	if len(list) == 0 {
		l.fail(at, "must be the list of codes")
	}
	for i, v := range list {
		at := fmt.Sprintf("%s/%d", at, i)
		raw, _ := v.(map[string]any)
		l.need(raw, at, []string{"code", "status", "done", "meaning"}, "fields")
		name, _ := raw["code"].(string)
		status, _ := integer(raw["status"])
		code := Code{Code: name, Status: int(status), Unknown: raw["done"] == "unknown", Fields: l.texts(raw["fields"], at+"/fields")}
		switch {
		case !fieldName.MatchString(name) || l.out.codes[name].Code != "":
			l.fail(at, "the code %q is repeated or not in snake_case", name)
		case status < 400 || status > 599 || http.StatusText(int(status)) == "":
			l.fail(at, "the code %s has no valid status", name)
		case raw["done"] != "nothing" && raw["done"] != "unknown":
			l.fail(at, "done is nothing or unknown")
		case code.Unknown && status != http.StatusInternalServerError:
			l.fail(at, "only an error 500 may leave the result unknown")
		}
		l.out.codes[name] = code
		l.out.Codes = append(l.out.Codes, code)
	}
}

// components reads the schemas, and the answers of what is not an operation, which are there for that only.
func (l *loader) components() {
	components := l.member(l.doc, "#", "components")
	l.only(components, "#/components", "securitySchemes", "parameters", "headers", "responses", "schemas")
	for _, name := range slices.Sorted(maps.Keys(l.member(components, "#/components", "schemas"))) {
		at := "#/components/schemas/" + name
		s := l.schemaRef(map[string]any{"$ref": at}, at)
		if name != "ProblemCode" {
			continue
		}
		words := make([]any, len(l.out.Codes))
		for i, code := range l.out.Codes {
			words[i] = code.Code
		}
		if !slices.Equal(s.words, words) {
			l.fail(at, "the list is not the one of x-problem-codes, in the same order")
		}
	}
	for _, scheme := range []string{"session", "token"} {
		if l.member(l.member(components, "", "securitySchemes"), "", scheme) == nil {
			l.fail("#/components/securitySchemes", "%s is missing", scheme)
		}
	}
	for name, status := range map[string]int{"RouteNotFound": http.StatusNotFound, "MethodNotAllowed": http.StatusMethodNotAllowed} {
		ref := "#/components/responses/" + name
		l.out.unrouted[status] = l.response(map[string]any{"$ref": ref}, ref, status)
	}
}

// unused refuses a component, a tag or a code that nothing uses.
func (l *loader) unused() {
	components, _ := l.doc["components"].(map[string]any)
	// What a component refers to counts only if something uses the component.
	reached := map[string]bool{}
	var reach func(v any)
	reach = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, item := range v {
				reach(item)
			}
		case map[string]any:
			for name, item := range v {
				ref, ok := item.(string)
				if name != "$ref" || !ok {
					reach(item)
				} else if !reached[ref] {
					reached[ref] = true
					parts := strings.Split(ref, "/")
					section, _ := components[parts[len(parts)-2]].(map[string]any)
					reach(section[parts[len(parts)-1]])
				}
			}
		}
	}
	reach(l.doc["paths"])
	for _, response := range []string{"RouteNotFound", "MethodNotAllowed"} {
		reach(map[string]any{"$ref": "#/components/responses/" + response})
	}
	for _, section := range slices.Sorted(maps.Keys(components)) {
		for _, name := range slices.Sorted(maps.Keys(l.member(components, "#/components", section))) {
			ref := "#/components/" + section + "/" + name
			if section != "securitySchemes" && !reached[ref] {
				l.fail(ref, "nothing uses it")
			}
		}
	}
	answers := slices.Collect(maps.Values(l.out.unrouted))
	for _, o := range l.out.Operations {
		answers = append(answers, slices.Collect(maps.Values(o.responses))...)
	}
	for _, code := range l.out.Codes {
		if !slices.ContainsFunc(answers, func(r *response) bool { return slices.Contains(r.codes, code.Code) }) {
			l.fail("#/x-problem-codes", "no answer has the code %s", code.Code)
		}
	}
}

// response reads an answer, with its examples.
func (l *loader) response(v any, at string, status int) *response {
	raw, at := l.resolve(v, at, "responses")
	out := &response{headers: map[string]*parameter{}}
	if raw == nil {
		return out
	}
	l.need(raw, at, []string{"description"}, "headers", "content", "x-codes")
	headers := l.member(raw, at, "headers")
	for _, name := range slices.Sorted(maps.Keys(headers)) {
		header, where := l.resolve(headers[name], at+"/headers/"+name, "headers")
		l.need(header, where, []string{"description", "schema"}, "required")
		out.headers[name] = &parameter{required: l.flag(header, where, "required", false), schema: l.schema(header["schema"], where+"/schema")}
	}
	out.codes = l.texts(raw["x-codes"], at+"/x-codes")
	if status < http.StatusBadRequest {
		if out.codes != nil {
			l.fail(at, "x-codes is only for errors")
		}
		if raw["content"] != nil {
			if cm, ok := raw["content"].(map[string]any); ok && cm[jsonType] == nil {
				for _, mt := range exportMediaTypes {
					if _, present := cm[mt]; present {
						out.mediaTypes = append(out.mediaTypes, mt)
					}
				}
				if len(out.mediaTypes) > 0 {
					l.only(cm, at+"/content", out.mediaTypes...)
					out.content = &schema{open: true}
					return out
				}
			}
			out.content, _ = l.content(raw, at, jsonType)
		}
		return out
	}

	var fields []string
	if len(out.codes) == 0 {
		l.fail(at, "an error needs x-codes")
	}
	for _, name := range out.codes {
		code, ok := l.out.codes[name]
		if !ok {
			l.fail(at, "the code %s is not in x-problem-codes", name)
		} else if code.Status != status {
			l.fail(at, "the code %s is of the status %d, and not %d", name, code.Status, status)
		}
		fields = append(fields, code.Fields...)
	}
	var examples map[string]any
	if out.content, examples = l.content(raw, at, problemType); out.content == nil {
		out.content = &schema{open: true} // an error was already found
		return out
	}
	for _, where := range slices.Sorted(maps.Keys(examples)) {
		if err := l.out.checkProblem(out, status, examples[where], where); err != nil {
			l.report(err)
		}
	}
	for _, name := range problemFields {
		if !slices.Contains(out.content.required, name) {
			l.fail(at, "an error needs the field %s, always present", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(out.content.props)) {
		if !slices.Contains(problemFields, name) && !slices.Contains(fields, name) {
			l.fail(at, "none of its codes has the field %s in x-problem-codes", name)
		}
	}
	for _, name := range out.codes {
		want := l.out.codes[name].Fields
		if len(want) > 0 && !slices.ContainsFunc(want, func(f string) bool { return out.content.props[f] != nil }) {
			l.fail(at, "the schema has no field of the code %s (%s)", name, strings.Join(want, ", "))
		}
	}
	return out
}

// checkProblem checks an error that already follows the schema of its answer.
func (c *Contract) checkProblem(r *response, status int, body any, at string) error {
	fields, _ := body.(map[string]any)
	name, _ := fields["code"].(string)
	if !slices.Contains(r.codes, name) {
		return fmt.Errorf("%s: the code %s is not one of this answer (%s)", at, name, strings.Join(r.codes, ", "))
	}
	if n, _ := integer(fields["status"]); n != int64(status) {
		return fmt.Errorf("%s: the field status is %d, and the status of the answer is %d", at, n, status)
	}
	if fields["title"] != http.StatusText(status) {
		return fmt.Errorf("%s: the title is not the name of the status, %s", at, http.StatusText(status))
	}
	for _, field := range slices.Sorted(maps.Keys(r.content.props)) {
		if slices.Contains(problemFields, field) {
			continue
		}
		_, has := fields[field]
		if want := slices.Contains(c.codes[name].Fields, field); has != want {
			return fmt.Errorf("%s: the field %s is there: %t; with the code %s it should be: %t", at, field, has, name, want)
		}
	}
	return nil
}

// content reads the body of a request or of an answer, and returns its examples that follow the schema.
func (l *loader) content(raw map[string]any, at, mediaType string) (s *schema, examples map[string]any) {
	content := l.member(raw, at, "content")
	l.need(content, at+"/content", []string{mediaType})
	at += "/content/" + mediaType
	media := l.member(content, at, mediaType)
	if media == nil {
		return nil, nil
	}
	l.need(media, at, []string{"schema"}, "example", "examples")
	s = l.schema(media["schema"], at+"/schema")
	examples = map[string]any{}
	if example, ok := media["example"]; ok {
		examples[at+"/example"] = example
	}
	for name, v := range l.member(media, at, "examples") {
		example, _ := v.(map[string]any)
		l.need(example, at+"/examples/"+name, []string{"summary", "value"})
		examples[at+"/examples/"+name] = example["value"]
	}
	if len(examples) == 0 {
		l.fail(at, "an example is missing")
	}
	for _, where := range slices.Sorted(maps.Keys(examples)) {
		if err := s.check(examples[where], where); err != nil {
			l.report(err)
			delete(examples, where)
		}
	}
	return s, examples
}

var (
	pathForm      = regexp.MustCompile(`^(/([a-z0-9.-]+|\{[a-z]+\}))+$`)
	pathParameter = regexp.MustCompile(`\{([a-z]+)\}`)
	camelCase     = regexp.MustCompile(`^[a-z][A-Za-z0-9]*$`)
	phaseForm     = regexp.MustCompile(`^F[0-9]+$`)
)

var methods = map[string]string{
	"get": http.MethodGet, "put": http.MethodPut, "post": http.MethodPost, "patch": http.MethodPatch, "delete": http.MethodDelete,
}

func (l *loader) paths(tags map[string]bool) {
	ids := map[string]bool{}
	paths := l.member(l.doc, "#", "paths")
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		at := "#/paths/" + path
		item := l.member(paths, "#/paths", path)
		if !pathForm.MatchString(path) {
			l.fail(at, "the path is not in the form of the others")
		}
		l.only(item, at, append(slices.Collect(maps.Keys(methods)), "parameters")...)
		for _, method := range slices.Sorted(maps.Keys(methods)) {
			raw := l.member(item, at, method)
			if raw == nil {
				continue
			}
			o := &Operation{Method: methods[method], Path: path}
			l.operation(o, raw, item["parameters"], at+"/"+method)
			if ids[o.ID] {
				l.fail(at+"/"+method, "the operationId %s is repeated", o.ID)
			}
			ids[o.ID] = true
			for _, tag := range l.texts(raw["tags"], at+"/tags") {
				if _, ok := tags[tag]; !ok {
					l.fail(at+"/"+method, "the tag %s is not in tags", tag)
				}
				tags[tag] = true
			}
			l.out.Operations = append(l.out.Operations, o)
		}
	}
	for _, tag := range slices.Sorted(maps.Keys(tags)) {
		if !tags[tag] {
			l.fail("#/tags", "nothing uses the tag %s", tag)
		}
	}
	if len(l.out.Operations) == 0 {
		l.fail("#/paths", "there is no operation")
	}
}

func (l *loader) operation(o *Operation, raw map[string]any, shared any, at string) {
	l.need(raw, at, []string{"operationId", "tags", "summary", "security", "x-minimum-role", "x-phase", "responses"},
		"description", "parameters", "requestBody", "x-acme-token", "x-temporary-password", "x-renews-session",
		"x-shows-secret", "x-manage-keys", "x-export-private-keys", "x-reauth-required")
	o.ID, _ = raw["operationId"].(string)
	o.Phase, _ = raw["x-phase"].(string)
	if !camelCase.MatchString(o.ID) || !phaseForm.MatchString(o.Phase) {
		l.fail(at, "operationId is not in camelCase, or x-phase is not a phase, such as F2")
	}
	l.access(o, raw, at)

	o.parameters = map[string]*parameter{}
	for where, list := range map[string]any{at[:strings.LastIndex(at, "/")]: shared, at: raw["parameters"]} {
		params, _ := list.([]any)
		for i, v := range params {
			l.parameter(o, v, fmt.Sprintf("%s/parameters/%d", where, i))
		}
	}
	names := []string{}
	for _, match := range pathParameter.FindAllStringSubmatch(o.Path, -1) {
		names = append(names, match[1])
		if p := o.parameters["path "+match[1]]; p == nil || !p.required {
			l.fail(at, "the parameter %s of the path is missing, or not required", match[1])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(o.parameters)) {
		if name, ok := strings.CutPrefix(name, "path "); ok && !slices.Contains(names, name) {
			l.fail(at, "the path has no parameter %s", name)
		}
	}

	if body := l.member(raw, at, "requestBody"); body != nil {
		at := at + "/requestBody"
		l.need(body, at, []string{"required", "content"})
		if body["required"] != true {
			l.fail(at, "a body is always required")
		}
		o.request, _ = l.content(body, at, jsonType)
		o.request.each(map[*schema]bool{}, func(s *schema) {
			if slices.Contains(s.kinds, "object") && !s.closed {
				l.fail(at, "an object of a request needs additionalProperties: false")
			}
		})
	}
	o.responses = map[int]*response{}
	responses := l.member(raw, at, "responses")
	for _, key := range slices.Sorted(maps.Keys(responses)) {
		at := at + "/responses/" + key
		status, err := strconv.Atoi(key)
		if err != nil || http.StatusText(status) == "" {
			l.fail(at, "not a status")
			continue
		}
		o.responses[status] = l.response(responses[key], at, status)
	}
	l.rules(o, at)
}

func (l *loader) access(o *Operation, raw map[string]any, at string) {
	role, _ := raw["x-minimum-role"].(string)
	o.MinimumRole = Role(role)
	if !slices.Contains(roles, o.MinimumRole) {
		l.fail(at, "x-minimum-role is not a role")
	}
	security, ok := raw["security"].([]any)
	for _, v := range security {
		scheme, _ := v.(map[string]any)
		_, session := scheme["session"]
		_, token := scheme["token"]
		ok = ok && len(scheme) == 1 && session != token
		o.Session, o.Token = o.Session || session, o.Token || token
	}
	if !ok || (o.MinimumRole == None) != (len(security) == 0) {
		l.fail(at, "security has session, token or both; it is empty only with the minimum role none")
	}
	o.AcmeToken = l.flag(raw, at, "x-acme-token", false)
	o.TemporaryPassword = l.flag(raw, at, "x-temporary-password", false)
	o.RenewsSession = l.flag(raw, at, "x-renews-session", true)
	o.showSecret = l.flag(raw, at, "x-shows-secret", false)
	o.ManageKeys = l.flag(raw, at, "x-manage-keys", false)
	o.ExportPrivateKeys = l.flag(raw, at, "x-export-private-keys", false)
	o.ReauthRequired = l.flag(raw, at, "x-reauth-required", false)
	if o.AcmeToken && !o.Token || o.TemporaryPassword && !o.Session {
		l.fail(at, "x-acme-token needs token in security, and x-temporary-password needs session")
	}
	if (o.ManageKeys || o.ExportPrivateKeys) && !o.Token {
		l.fail(at, "x-manage-keys and x-export-private-keys need token in security")
	}
	if o.ReauthRequired && !o.Session {
		l.fail(at, "x-reauth-required needs session in security")
	}
}

func (l *loader) parameter(o *Operation, v any, at string) {
	raw, at := l.resolve(v, at, "parameters")
	if raw == nil {
		return
	}
	l.need(raw, at, []string{"name", "in", "description", "schema"}, "required")
	name, _ := raw["name"].(string)
	in, _ := raw["in"].(string)
	switch {
	case in != "path" && in != "query" && in != "header":
		l.fail(at, "a parameter is in path, query or header")
	case in == "query" && !fieldName.MatchString(name):
		l.fail(at, "the name of the parameter %s is not in snake_case", name)
	case o.parameters[in+" "+name] != nil:
		l.fail(at, "the parameter %s is repeated", name)
	}
	o.parameters[in+" "+name] = &parameter{required: l.flag(raw, at, "required", false), schema: l.schema(raw["schema"], at+"/schema")}
}

// rules checks what every operation of this API does in the same way (specs/009).
func (l *loader) rules(o *Operation, at string) {
	has := func(status int) bool { return o.responses[status] != nil }
	want := func(when bool, reason string, statuses ...int) {
		for _, status := range statuses {
			if when && !has(status) {
				l.fail(at, "%s needs the answer %d", reason, status)
			}
		}
	}
	const (
		conditional = "header If-Match"
		creating    = "header If-None-Match"
		origin      = "header X-UDNS-Request"
		account     = "header X-UDNS-Account"
	)
	write := o.Method != http.MethodGet
	match := o.parameters[conditional]
	want(true, "every operation", http.StatusBadRequest, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable)
	want(o.MinimumRole != None, "an operation with a credential", http.StatusUnauthorized, http.StatusForbidden)
	want(strings.Contains(o.Path, "{"), "a path with a parameter", http.StatusNotFound)
	want(o.request != nil, "a body", http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity)
	want(match != nil, "If-Match", http.StatusPreconditionFailed, http.StatusPreconditionRequired)
	if has(http.StatusBadGateway) || has(http.StatusGatewayTimeout) {
		l.fail(at, "502 and 504 are the answers of whoever is in the middle, and never of the API")
	}
	if o.parameters[creating] != nil && o.Method != http.MethodGet && (match == nil || match.required) {
		l.fail(at, "If-None-Match needs an If-Match that is not required")
	}
	if write != (o.parameters[origin] != nil) {
		l.fail(at, "X-UDNS-Request is of every operation that is not a GET, and only of them")
	}
	if o.Session != (o.parameters[account] != nil) {
		l.fail(at, "X-UDNS-Account is of every operation that takes a session, and only of them")
	}
	if p := o.parameters[account]; p != nil && p.required {
		l.fail(at, "X-UDNS-Account must be optional")
	}
	switch o.Method {
	case http.MethodGet:
		if o.request != nil || match != nil {
			l.fail(at, "a GET has no body and no If-Match")
		}
	case http.MethodPut, http.MethodPatch, http.MethodDelete:
		// The session, own password, and node-local TLS certificate/CSR files have no store version.
		if match == nil && o.Path != "/session" && o.Path != "/me/password" &&
			o.Path != "/keys/tls/certificate" && o.Path != "/keys/tls/csr" {
			l.fail(at, "a change of something that exists needs If-Match")
		}
	}

	success := 0
	for _, status := range slices.Sorted(maps.Keys(o.responses)) {
		r := o.responses[status]
		if status == http.StatusNotModified {
			if o.Method != http.MethodGet || o.parameters[creating] == nil || r.content != nil {
				l.fail(at, "304 Not Modified is only for a GET with If-None-Match, without a body")
			}
			continue
		}
		if status < http.StatusBadRequest {
			success++
			if (o.Method == http.MethodDelete) != (status == http.StatusNoContent) || (status == http.StatusNoContent) != (r.content == nil) {
				l.fail(at, "a DELETE, and only it, answers 204, without a body")
			}
			if match != nil && r.content != nil && r.headers["ETag"] == nil {
				l.fail(at, "the answer %d to a change with If-Match needs ETag", status)
			}
		}
		for _, code := range r.codes {
			if l.out.codes[code].Unknown && !write {
				l.fail(at, "the code %s is only for a change", code)
			}
		}
		if r.headers["Retry-After"] == nil && status == http.StatusTooManyRequests {
			l.fail(at, "the answer 429 needs Retry-After")
		}
		r.content.each(map[*schema]bool{}, func(s *schema) {
			if s.closed {
				l.fail(at, "the answer %d has an object with additionalProperties: false, which is only for requests", status)
			}
			if s.secret && (!o.showSecret || status >= http.StatusBadRequest) {
				l.fail(at, "the answer %d shows a secret", status)
			}
		})
	}
	if success != 1 {
		l.fail(at, "an operation has one answer of success")
	}
}
