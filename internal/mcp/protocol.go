package mcp

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
)

// Standard JSON-RPC 2.0 error codes.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

func rpcErrReply(status int, id json.RawMessage, code int, message string) httpReply {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return httpReply{
		status: status,
		body: rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: code, Message: message},
		},
	}
}

func rpcOKReply(id json.RawMessage, result any) httpReply {
	return httpReply{
		status: http.StatusOK,
		body: rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  result,
		},
	}
}

// dispatch decodes a JSON-RPC 2.0 message and routes it to the matching MCP method.
func (s *Server) dispatch(r *request) httpReply {
	raw := jsontext.Value(r.body)
	if len(raw) == 0 {
		return rpcErrReply(http.StatusBadRequest, nil, codeParseError, "Parse error: invalid JSON.")
	}
	tooManyDepth, err := validateJSON(raw, maxObjectFields)
	if err != nil && !errors.Is(err, errTooManyFields) {
		return rpcErrReply(http.StatusBadRequest, nil, codeParseError, "Parse error: invalid JSON.")
	}
	if raw.Kind() != '{' {
		return rpcErrReply(http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: body must be a JSON-RPC 2.0 object.")
	}
	if tooManyDepth == 1 {
		return rpcErrReply(http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: too many top-level fields.")
	}

	envelope, err := readJSONObject(raw, maxObjectFields, true)
	if err != nil {
		if errors.Is(err, errTooManyFields) {
			return rpcErrReply(http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: too many top-level fields.")
		}
		return rpcErrReply(http.StatusBadRequest, nil, codeParseError, "Parse error: invalid JSON object.")
	}
	for k := range envelope {
		switch k {
		case "jsonrpc", "id", "method", "params":
		default:
			return rpcErrReply(http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: unknown top-level field.")
		}
	}

	var version string
	if v, ok := envelope["jsonrpc"]; !ok || v.Kind() != '"' || jsonv2.Unmarshal(v, &version) != nil || version != "2.0" {
		return rpcErrReply(http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: jsonrpc must be \"2.0\".")
	}

	var method string
	if v, ok := envelope["method"]; !ok || v.Kind() != '"' || jsonv2.Unmarshal(v, &method) != nil || method == "" {
		return rpcErrReply(http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: method must be a non-empty string.")
	}
	r.method = method

	var id json.RawMessage
	hasID := false
	if rawID, ok := envelope["id"]; ok {
		if k := rawID.Kind(); k != '"' && k != '0' {
			return rpcErrReply(http.StatusBadRequest, nil, codeInvalidRequest, "Invalid Request: id must be a string or number.")
		}
		hasID = true
		id = rawID
	}

	params := envelope["params"]
	if len(params) > 0 && params.Kind() != '{' && params.Kind() != 'n' {
		if !hasID {
			return rpcErrReply(http.StatusBadRequest, nil, codeInvalidParams, "Invalid params: params must be an object.")
		}
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: params must be an object.")
	}
	if tooManyDepth >= 2 {
		if !hasID {
			return rpcErrReply(http.StatusBadRequest, nil, codeInvalidParams, "Invalid params: object has too many fields.")
		}
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: object has too many fields.")
	}

	// Handle notifications (no id): Streamable HTTP returns 202 Accepted with no body.
	if !hasID {
		return httpReply{status: http.StatusAccepted}
	}

	// Notifications must not carry an id.
	if method == "notifications/initialized" {
		return rpcErrReply(http.StatusOK, id, codeInvalidRequest, "Invalid Request: notifications/initialized must not include an id.")
	}

	switch method {
	case "initialize":
		return s.handleInitialize(id, params)
	case "ping":
		return handlePing(id, params)
	case "tools/list":
		return s.handleToolsList(r, id, params)
	case "tools/call":
		return s.handleToolsCall(r, id, params)
	default:
		return rpcErrReply(http.StatusOK, id, codeMethodNotFound, "Method not found.")
	}
}

func (s *Server) handleInitialize(id json.RawMessage, params jsontext.Value) httpReply {
	if len(params) == 0 || params.Kind() != '{' {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: initialize requires an object with protocolVersion.")
	}
	fields, err := readJSONObject(params, maxObjectFields, true)
	if err != nil {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params.")
	}
	pv, ok := fields["protocolVersion"]
	var requested string
	if !ok || pv.Kind() != '"' || jsonv2.Unmarshal(pv, &requested) != nil || requested == "" {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: protocolVersion must be a non-empty string.")
	}
	if capVal, exists := fields["capabilities"]; exists && capVal.Kind() != '{' && capVal.Kind() != 'n' {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: capabilities must be an object.")
	}
	if infoVal, exists := fields["clientInfo"]; exists && infoVal.Kind() != '{' && infoVal.Kind() != 'n' {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: clientInfo must be an object.")
	}
	if metaVal, exists := fields["_meta"]; exists && metaVal.Kind() != '{' && metaVal.Kind() != 'n' {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: _meta must be an object.")
	}

	negotiated := ProtocolVersion
	if requested == PreviousProtocolVersion || requested == ProtocolVersion {
		negotiated = requested
	}
	ver := s.Version
	if ver == "" {
		ver = "dev"
	}
	return rpcOKReply(id, map[string]any{
		"protocolVersion": negotiated,
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
		},
		"serverInfo": map[string]any{
			"name":    "udns-server",
			"version": ver,
		},
	})
}

func handlePing(id json.RawMessage, params jsontext.Value) httpReply {
	if len(params) > 0 && params.Kind() == '{' {
		fields, err := readJSONObject(params, maxObjectFields, true)
		if err != nil {
			return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params.")
		}
		for k, v := range fields {
			if k != "_meta" {
				return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: ping takes no parameters.")
			}
			if v.Kind() != '{' && v.Kind() != 'n' {
				return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: _meta must be an object.")
			}
		}
	}
	return rpcOKReply(id, map[string]any{})
}

func (s *Server) handleToolsList(r *request, id json.RawMessage, params jsontext.Value) httpReply {
	if len(params) > 0 && params.Kind() == '{' {
		fields, err := readJSONObject(params, maxObjectFields, true)
		if err != nil {
			return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params.")
		}
		for k, v := range fields {
			switch k {
			case "_meta":
				if v.Kind() != '{' && v.Kind() != 'n' {
					return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: _meta must be an object.")
				}
			case "cursor":
				if v.Kind() != 'n' {
					var cur string
					if v.Kind() != '"' || jsonv2.Unmarshal(v, &cur) != nil || cur != "" {
						return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: invalid cursor.")
					}
				}
			default:
				return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: unknown field.")
			}
		}
	}

	tools, err := s.allowedTools(r)
	if err != nil {
		p := problemOf(err, false)
		r.setToolProblem(p)
		return rpcErrReply(http.StatusOK, id, codeInternalError, p.detail)
	}
	return rpcOKReply(id, map[string]any{"tools": tools})
}

// secretRawJSON wraps pre-serialized JSON containing private key material so handleToolsCall
// can zero the temporary slice immediately after encoding the JSON-RPC tool response.
type secretRawJSON []byte

func (s secretRawJSON) MarshalJSON() ([]byte, error) {
	return s, nil
}

func (s secretRawJSON) Clear() {
	clear(s)
}

func (s *Server) handleToolsCall(r *request, id json.RawMessage, params jsontext.Value) httpReply {
	if len(params) == 0 || params.Kind() != '{' {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: tools/call requires an object with name.")
	}
	fields, err := readJSONObject(params, maxObjectFields, true)
	if err != nil {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params.")
	}
	for k, v := range fields {
		switch k {
		case "name", "arguments":
		case "_meta":
			if v.Kind() != '{' && v.Kind() != 'n' {
				return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: _meta must be an object.")
			}
		default:
			return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: unknown field.")
		}
	}
	nameVal, ok := fields["name"]
	var toolName string
	if !ok || nameVal.Kind() != '"' || jsonv2.Unmarshal(nameVal, &toolName) != nil || toolName == "" {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: name must be a non-empty string.")
	}
	args := fields["arguments"]
	if len(args) > 0 && args.Kind() != '{' && args.Kind() != 'n' {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Invalid params: arguments must be an object.")
	}

	spec, exists := toolByName(toolName)
	if !exists {
		return rpcErrReply(http.StatusOK, id, codeInvalidParams, "Unknown tool.")
	}
	r.tool = toolName

	out, err := s.runTool(r, spec, args)
	if err != nil {
		p := problemOf(err, spec.write)
		r.setToolProblem(p)
		return rpcOKReply(id, toolErrorResult(p))
	}
	if c, ok := out.(interface{ Clear() }); ok {
		defer c.Clear()
	}
	noCache := spec.noCache || r.noCache
	res, err := encodeToolSuccessResult(out, noCache)
	if res.IsError {
		r.toolErrCode = "internal_error"
		r.toolErrStatus = http.StatusInternalServerError
		r.toolErrCause = err
	}
	rep := rpcOKReply(id, res)
	rep.noCache = noCache
	return rep
}

func (r *request) setToolProblem(p *problem) {
	if p == nil {
		return
	}
	status := statuses[p.code]
	if status == 0 {
		status = http.StatusInternalServerError
	}
	r.toolErrCode = p.code
	r.toolErrStatus = status
	r.toolErrCause = p.cause
}

func toolSuccessResult(payload any) callToolResult {
	res, _ := encodeToolSuccessResult(payload, false)
	return res
}

func encodeToolSuccessResult(payload any, noCache bool) (callToolResult, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return toolErrorResult(newProblem("internal_error", "The server failed to encode the tool response.")), err
	}
	if noCache {
		defer clear(data)
	}
	return callToolResult{
		Content: []textContent{{Type: "text", Text: string(data)}},
		IsError: false,
	}, nil
}

func toolErrorResult(p *problem) callToolResult {
	data, err := json.Marshal(p.toolBody())
	if err != nil {
		data = []byte(`{"code":"internal_error","detail":"The server failed."}`)
	}
	return callToolResult{
		Content: []textContent{{Type: "text", Text: string(data)}},
		IsError: true,
	}
}
