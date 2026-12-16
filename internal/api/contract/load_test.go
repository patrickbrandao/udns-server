package contract

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

var contractText = sync.OnceValues(func() ([]byte, error) { return os.ReadFile("../openapi.json") })

// document returns the contract of the repository, to be changed by a test.
func document(t *testing.T) map[string]any {
	t.Helper()
	data, err := contractText()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := decode(data)
	if err != nil {
		t.Fatal(err)
	}
	root, ok := doc.(map[string]any)
	if !ok {
		t.Fatal("the contract is not an object")
	}
	return root
}

func loaded(t *testing.T) *Contract {
	t.Helper()
	c, err := read(document(t))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// value reads a JSON value written in a test.
func value(t *testing.T, text string) any {
	t.Helper()
	v, err := decode([]byte(text))
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return v
}

// set changes one place of a document, whose names are separated by spaces. An empty text takes it away.
func set(t *testing.T, doc any, place, text string) {
	t.Helper()
	names := strings.Split(place, " ")
	for _, name := range names[:len(names)-1] {
		switch v := doc.(type) {
		case map[string]any:
			doc = v[name]
		case []any:
			i, err := strconv.Atoi(name)
			if err != nil || i >= len(v) {
				t.Fatalf("%s: no item %s", place, name)
			}
			doc = v[i]
		default:
			t.Fatalf("%s: nothing at %s", place, name)
		}
	}
	last := names[len(names)-1]
	switch v := doc.(type) {
	case map[string]any:
		if text == "" {
			if _, ok := v[last]; !ok {
				t.Fatalf("%s: there is nothing to take away", place)
			}
			delete(v, last)
			return
		}
		v[last] = value(t, text)
	case []any:
		i, err := strconv.Atoi(last)
		if err != nil || i >= len(v) {
			t.Fatalf("%s: no item %s", place, last)
		}
		v[i] = value(t, text)
	default:
		t.Fatalf("%s: nothing there", place)
	}
}

// Every rule of the contract, each with a change that breaks it.
func TestLoadRefuses(t *testing.T) {
	const (
		schemas   = "components schemas "
		responses = "components responses "
		zonesGet  = "paths /zones get "
		zonesPost = "paths /zones post "
		rrsetPut  = "paths /zones/{zone}/rrsets/{name}/{type} put "
		zone      = "paths /zones/{zone} "
	)
	for _, c := range []struct{ place, text, want string }{
		// What the task 119 asks for: a broken reference, a code out of the list and an example that is not valid.
		{zonesGet + "responses 200 content application/json schema $ref", `"#/components/schemas/ZonePages"`, `the reference "#/components/schemas/ZonePages" leads nowhere`},
		{responses + "NotFound x-codes 0", `"not_here"`, "the code not_here is not in x-problem-codes"},
		{zonesGet + "responses 200 content application/json example items 0 serial", `"1"`, "example.items[0].serial: is string, and not integer"},

		{"openapi", `"3.0.0"`, "must be 3.1.0"},
		{"webhooks", `{}`, "webhooks is not expected here"},
		{"info title", "", "#/info: title is missing"},
		{"info", `"x"`, "#/info: must be an object"},
		{"servers", `[]`, "must have one server"},
		{"servers 0 url", `"/api/v1/"`, "must have one server"},
		{"tags 0 description", `""`, "#/tags/0: description is missing"},
		{"tags 0 name", `"Sessions"`, "nothing uses the tag Sessions"},
		{zonesGet + "tags 0", `"Zone"`, "the tag Zone is not in tags"},
		{"x-problem-codes", "", "must be the list of codes"},
		{"x-problem-codes 0 code", `"Bad"`, `the code "Bad" is repeated or not in snake_case`},
		{"x-problem-codes 1 code", `"malformed_request"`, `the code "malformed_request" is repeated`},
		{"x-problem-codes 0 status", `200`, "has no valid status"},
		{"x-problem-codes 0 status", `422`, "the code malformed_request is of the status 422, and not 400"},
		{"x-problem-codes 0 done", `"maybe"`, "done is nothing or unknown"},
		{"x-problem-codes 0 done", `"unknown"`, "only an error 500 may leave the result unknown"},
		{"x-problem-codes 0 fields", `["errors"]`, "the schema has no field of the code malformed_request (errors)"},
		{"x-problem-codes 0 fields", `["a", "a"]`, "must be a list of texts, without repetition"},
		{responses + "InvalidRequest x-codes 0", `"version_required"`, "the code version_required is of the status 428, and not 422"},
		{schemas + "ProblemCode enum 0", `"invalid_token"`, "enum has a value that is repeated"},
		{schemas + "ProblemCode enum", `["not_found"]`, "the list is not the one of x-problem-codes"},
		{responses + "VersionRequired x-codes", `[]`, "an error needs x-codes"},
		{responses + "VersionRequired description", "", "description is missing"},
		{"components securitySchemes token", "", "securitySchemes: token is missing"},
		{"components examples", `{}`, "examples is not expected here"},
		{schemas + "Unused", `{"type": "boolean"}`, "#/components/schemas/Unused: nothing uses it"},
		{responses + "RouteNotFound", "", `"#/components/responses/RouteNotFound" leads nowhere`},
		{responses + "ReadFailed x-codes 0", `"result_unknown"`, "the code result_unknown is only for a change"},
		{zone + "delete responses 409", `{"$ref": "#/components/responses/InvalidRequest"}`, "is of the status 422, and not 409"},
		{"paths /debug put responses 200 x-codes", `["not_found"]`, "x-codes is only for errors"},

		// Errors.
		{responses + "NotFound content application/problem+json example status", `405`, "the field status is 405, and the status of the answer is 404"},
		{responses + "NotFound content application/problem+json example title", `"Lost"`, "the title is not the name of the status, Not Found"},
		{responses + "NotFound content application/problem+json example code", `"forbidden"`, "the code forbidden is not one of this answer (not_found)"},
		{responses + "NotFound content application/problem+json example code", `"lost"`, "example.code: is not one of the values of the list"},
		{responses + "NotFound content application/problem+json example errors", `[]`, `the field "errors" is not in the contract`},
		{responses + "NotFound content application/problem+json example", "", "an example is missing"},
		{responses + "NotFound content", "", "application/problem+json is missing"},
		{responses + "NotFound content application/problem+json schema $ref", `"#/components/schemas/ProblemWithErrors"`, "none of its codes has the field errors"},
		{responses + "NotFound content application/problem+json schema $ref", `"#/components/schemas/Permission"`, "an error needs the field code, always present"},
		{"paths /zones/{zone}/dnssec/{action} post responses 409 content application/problem+json examples state value available_at",
			`"2026-01-31T13:00:00Z"`, "the field available_at is there: true; with the code dnssec_wrong_state it should be: false"},
		{"paths /zones/{zone}/dnssec/{action} post responses 409 content application/problem+json examples waiting value available_at",
			"", "the field available_at is there: false; with the code dnssec_waiting it should be: true"},
		{responses + "RRsetChanged content application/problem+json examples deleted summary", "", "summary is missing"},

		// Paths and operations.
		{"paths", `{}`, "there is no operation"},
		{"paths /Zones", `{}`, "the path is not in the form of the others"},
		{"paths /zones trace", `{}`, "trace is not expected here"},
		{zonesGet + "operationId", `"list-zones"`, "operationId is not in camelCase"},
		{zonesGet + "operationId", `"createZones"`, "the operationId createZones is repeated"},
		{zonesGet + "x-phase", `"2"`, "x-phase is not a phase"},
		{zonesGet + "x-minimum-role", "", "x-minimum-role is missing"},
		{zonesGet + "x-minimum-role", `"reader"`, "x-minimum-role is not a role"},
		{zonesGet + "x-minimum-role", `"none"`, "it is empty only with the minimum role none"},
		{zonesGet + "security", `[]`, "it is empty only with the minimum role none"},
		{zonesGet + "security 0", `{"session": [], "token": []}`, "security has session, token or both"},
		{zonesGet + "x-acme-token", `false`, "x-acme-token is true, or is not there"},
		{zonesGet + "security 1", `{"session": []}`, "x-acme-token needs token in security"},
		{zonesGet + "deprecated", `true`, "deprecated is not expected here"},
		{zone + "parameters", `[]`, "the parameter zone of the path is missing, or not required"},
		{zonesGet + "parameters 0", `{"$ref": "#/components/parameters/Zone"}`, "the path has no parameter zone"},
		{zonesGet + "parameters 0 in", `"cookie"`, "a parameter is in path, query or header"},
		{zonesGet + "parameters 0 name", `"Search"`, "the name of the parameter Search is not in snake_case"},
		{zonesGet + "parameters 0 name", `"query_log"`, "the parameter query_log is repeated"},
		{zonesGet + "parameters 0", `1`, "must be an object"},
		{zonesGet + "parameters 0 example", `"x"`, "example is not expected here"},
		{zonesPost + "requestBody required", `false`, "a body is always required"},
		{zonesPost + "requestBody content application/json examples one value contact", `"hostmaster.example.net"`, "contact: does not match the pattern"},
		{zonesPost + "requestBody content application/json schema $ref", `"#/components/schemas/Permission"`, "an object of a request needs additionalProperties: false"},
		{zonesPost + "responses 403", "", "an operation with a credential needs the answer 403"},
		{zonesPost + "responses 429", "", "every operation needs the answer 429"},
		{zonesPost + "responses 415", "", "a body needs the answer 415"},
		{zonesPost + "responses 201", "", "an operation has one answer of success"},
		{zonesPost + "responses default", `{}`, "responses/default: not a status"},
		{zonesPost + "responses 504", `{"$ref": "#/components/responses/ReadUnavailable"}`, "502 and 504 are the answers of whoever is in the middle"},
		{zonesPost + "parameters", `[]`, "X-UDNS-Request is of every operation that is not a GET"},
		{"paths /me get parameters", `[]`, "X-UDNS-Account is of every operation that takes a session"},
		{"paths /session post parameters 0", `{"$ref": "#/components/parameters/ExpectedAccount"}`, "X-UDNS-Account is of every operation that takes a session"},
		{"components parameters ExpectedAccount required", `true`, "X-UDNS-Account must be optional"},
		{zonesGet + "parameters 0", `{"$ref": "#/components/parameters/IfMatch"}`, "a GET has no body and no If-Match"},
		{zone + "get responses 404", "", "a path with a parameter needs the answer 404"},
		{zone + "delete parameters 0", `{"$ref": "#/components/parameters/RequestOrigin"}`, "a change of something that exists needs If-Match"},
		{zone + "delete responses 428", "", "If-Match needs the answer 428"},
		{zone + "delete responses 204 content", `{"application/json": {"schema": {"$ref": "#/components/schemas/Zone"}}}`, "a DELETE, and only it, answers 204, without a body"},
		{rrsetPut + "parameters 0 $ref", `"#/components/parameters/IfMatch"`, "If-None-Match needs an If-Match that is not required"},
		{rrsetPut + "responses 200 headers", "", "the answer 200 to a change with If-Match needs ETag"},
		{responses + "TooManyRequests headers", "", "the answer 429 needs Retry-After"},
		{"paths /tokens post x-shows-secret", "", "the answer 201 shows a secret"},
		{schemas + "Zone additionalProperties", `false`, "which is only for requests"},

		// Schemas.
		{schemas + "Role", `1`, "leads nowhere in components/schemas"},
		{schemas + "Zone properties role", `1`, "a schema is an object"},
		{schemas + "Role", `{}`, "a schema needs type, const, $ref, oneOf or allOf"},
		{schemas + "Role type", `"text"`, `the type "text" is not one of those`},
		{schemas + "Role type", `["string", "integer"]`, "a list in type has one type and null"},
		{schemas + "Role type", `1`, "type is a text or a list"},
		{schemas + "Role examples", `["editor"]`, "the keyword examples is not one of those that are checked"},
		{schemas + "Role maximum", `3`, "maximum is only for a schema of the type integer"},
		{schemas + "Role enum", `[]`, "enum is empty"},
		{schemas + "Role enum 0", `null`, "enum has a value that is repeated or not of the type"},
		{schemas + "Role pattern", `"^a"`, "a text has one, and only one, of"},
		{schemas + "Role enum 0", `["a"]`, "enum has a value that is repeated or not of the type"},
		{schemas + "Role $ref", `"#/components/schemas/Denial"`, "enum is not expected here"},
		{schemas + "NextCursor enum", `["a"]`, "does not agree with the type about null"},
		{schemas + "Id pattern", `"("`, "the pattern is not valid"},
		{schemas + "Id pattern", `1`, "the pattern is not a text"},
		{schemas + "Id pattern", "", "a text has one, and only one, of"},
		{schemas + "Id maxLength", "", "a text needs maxLength"},
		{schemas + "Id maxLength", `-1`, "maxLength is not a valid limit"},
		{schemas + "Id maxLength", `1.5`, "maxLength is not a valid limit"},
		{schemas + "Id minLength", `65`, "minLength is above maxLength"},
		{schemas + "Instant format", `"email"`, "the only format that is checked is date-time"},
		{schemas + "Detail x-free-text", `false`, "x-free-text is true, or is not there"},
		{schemas + "Ttl maximum", "", "a number needs minimum and maximum"},
		{schemas + "InputTtl default", `-1`, "default: is below minimum"},
		{schemas + "RecordList maxItems", "", "a list needs maxItems"},
		{schemas + "RecordList items", "", "a list needs items"},
		{schemas + "Zone properties", "", "an object needs properties"},
		{schemas + "Zone properties rrsetCount", `{"type": "boolean"}`, "the name of the field rrsetCount is not in snake_case"},
		{schemas + "Zone required 0", `"nome"`, "the required field nome is not in properties"},
		{schemas + "Zone additionalProperties", `{}`, "additionalProperties is true or false"},
		{schemas + "RestoreTarget oneOf", `[{"$ref": "#/components/schemas/RestoreBatch"}]`, "oneOf needs two schemas or more"},
		{schemas + "RestoreTarget type", `"object"`, "type is not expected here"},
		{schemas + "RestoreBatch properties scope const", `1`, "const is a text"},
		{schemas + "User allOf", `[]`, "allOf needs two schemas or more"},
		{schemas + "User allOf 1", `{"$ref": "#/components/schemas/Role"}`, "allOf is only for objects without additionalProperties"},
		{schemas + "User allOf 1 properties email", `{"type": "boolean"}`, "the field email is in two parts of allOf"},
		{schemas + "Switch", `{"$ref": "#/components/schemas/Switch"}`, "the reference leads back to itself"},
	} {
		t.Run(c.place+"="+c.text, func(t *testing.T) {
			doc := document(t)
			set(t, doc, c.place, c.text)
			if _, err := read(doc); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got the error %.600v\nwant %s", err, c.want)
			}
		})
	}
}

func TestLoadRefusesWhatIsNotAContract(t *testing.T) {
	for _, text := range []string{"", "{", "{} {}", "null", "[]", `"x"`, "{}", `{"paths": 1, "components": [], "tags": [1], "servers": [1], "x-problem-codes": [1]}`} {
		if _, err := Load([]byte(text)); err == nil {
			t.Errorf("%s: no error", text)
		}
	}
}

// An error of something that many operations use appears once.
func TestErrorsAreNotRepeated(t *testing.T) {
	doc := document(t)
	set(t, doc, "components responses NotFound content application/problem+json example status", "405")
	_, err := read(doc)
	if err == nil || strings.Count(err.Error(), "\n") != 0 {
		t.Errorf("got %v, want one error", err)
	}
}

func TestFromYAML(t *testing.T) {
	const text = "b: [1, -2, true, null, \"2026-01-31\"]\na: |\n  <x> \u00e9\n\"1\": {}\n"
	const want = "{\n \"b\": [\n  1,\n  -2,\n  true,\n  null,\n  \"2026-01-31\"\n ],\n \"a\": \"<x> \u00e9\\n\",\n \"1\": {}\n}\n"
	got, err := FromYAML([]byte(text))
	if err != nil || string(got) != want {
		t.Errorf("got %q, %v\nwant %q", got, err, want)
	}
	for _, c := range []struct{ text, want string }{
		{"", "cannot be read"},
		{"a: [", "cannot be read"},
		{"a: 1\n---\nb: 1\n", "more than one YAML document"},
		{"a: 1\na: 2\n", "repeated"},
		{"1: a\n", "line 1: a key is not a text"},
		{"a: 1\n? [b]\n: 2\n", "line 2: a key is not a text"},
		{"a: &x 1\n", "anchors are not accepted"},
		{"a: &x 1\nb: *x\n", "anchors are not accepted"},
		{"a:\n  b: 2026-01-31\n", "line 2: the value 2026-01-31 is not a text"},
		{"a: 2026-01-31T12:00:00Z\n", "is not a text"},
		{"a: [1.5]\n", "the value 1.5 is not a text"},
		{"a: 0x10\n", "the value 0x10 is not a text"},
		{"a: 010\n", "the value 010 is not a text"},
		{"a:\n", "a value is missing"},
		{"a: ~\n", "the value ~ is not a text"},
		{"a: TRUE\n", "the value TRUE is not a text"},
		{"a: !!binary eA==\n", "is not a text"},
	} {
		if out, err := FromYAML([]byte(c.text)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %s, %v; want the error %s", c.text, out, err, c.want)
		}
	}
}

func TestCodes(t *testing.T) {
	c := loaded(t)
	var unknown []string
	for _, code := range c.Codes {
		if code.Unknown {
			unknown = append(unknown, code.Code)
		}
	}
	if !slices.Equal(unknown, []string{"result_unknown"}) {
		t.Errorf("the codes %v leave the result unknown, want only result_unknown", unknown)
	}
}
