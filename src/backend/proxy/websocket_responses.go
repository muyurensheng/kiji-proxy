package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/dataiku/kiji-proxy/src/backend/pii"
)

var errUnsupportedEvent = errors.New("unsupported Responses WebSocket event")

// One active response per connection. Only a direct continuation inherits pairs.
type responseSession struct {
	service    *pii.MaskingService
	profile    *pii.ResolvedProfile
	mu         sync.Mutex
	codec      *openaiCodec
	previousID string
	pairs      map[string]string
	pairBytes  int
}

func (s *responseSession) transform(ctx context.Context, data []byte, outbound bool) ([][]byte, error) {
	var obj map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	if outbound {
		decoder.UseNumber()
	}
	if !json.Valid(data) || decoder.Decode(&obj) != nil || obj == nil || obj["stream_id"] != nil {
		return nil, errUnsupportedEvent
	}
	typ, _ := obj["type"].(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	if outbound {
		if typ != "response.create" || s.codec != nil {
			return nil, errUnsupportedEvent
		}
		switch obj["input"].(type) {
		case string, []any:
		case nil:
			if _, ok := obj["instructions"].(string); !ok {
				return nil, errUnsupportedEvent
			}
		default:
			return nil, errUnsupportedEvent
		}
		if obj["previous_response_id"] == nil {
			s.pairs = make(map[string]string)
			s.pairBytes = 0
		} else if s.previousID == "" || obj["previous_response_id"] != s.previousID {
			return nil, errUnsupportedEvent
		}
		req, err := s.service.BeginStrictRequest(ctx, s.profile)
		if err != nil {
			return nil, err
		}
		defer req.Close()
		req.ProtectPasswords(string(data), nil)
		for token, original := range s.pairs {
			req.RememberCredential(token, original)
		}
		if _, err = s.maskValue(req, obj, 0); err != nil {
			return nil, err
		}
		if err = req.Err(); err != nil {
			return nil, err
		}
		s.codec = newOpenAICodec(s.pairs)
		s.previousID = ""
	} else {
		if s.codec == nil {
			return [][]byte{data}, nil
		}
		tail, changed := s.codec.restoreEvent(typ, obj)
		// WebSockets do not retain the SSE audit transcript.
		s.codec.masked.Reset()
		s.codec.restored.Reset()
		switch typ {
		case "response.completed", "response.failed", "response.cancelled", "response.incomplete", "error":
			if typ == "response.completed" {
				response, _ := obj["response"].(map[string]any)
				s.previousID, _ = response["id"].(string)
			}
			s.codec = nil
		}
		if !changed {
			return [][]byte{data}, nil
		}
		if tail != nil {
			first, err := json.Marshal(tail)
			if err != nil {
				return nil, err
			}
			last, err := json.Marshal(obj)
			return [][]byte{first, last}, err
		}
	}
	encoded, err := json.Marshal(obj)
	return [][]byte{encoded}, err
}

func (s *responseSession) maskValue(req *pii.MaskingRequest, v any, depth int) (any, error) {
	if depth > 64 {
		return nil, errUnsupportedEvent
	}
	switch value := v.(type) {
	case map[string]any:
		for key, field := range value {
			switch key {
			case "image_url", "file_data", "file_id", "audio", "input_audio", "video_url":
				return nil, errUnsupportedEvent
			case "type", "role", "model", "id", "call_id", "previous_response_id", "encrypted_content", "status", "phase", "prompt_cache_key":
				if _, ok := field.(string); ok {
					continue
				}
			}
			masked, err := s.maskValue(req, field, depth+1)
			if err != nil {
				return nil, err
			}
			value[key] = masked
		}
	case []any:
		for i, item := range value {
			masked, err := s.maskValue(req, item, depth+1)
			if err != nil {
				return nil, err
			}
			value[i] = masked
		}
	case string:
		if value == "" {
			return value, nil
		}
		result := req.MaskText(value, "[WebSocket]")
		if err := req.Err(); err != nil {
			return nil, err
		}
		for token, original := range result.MaskedToOriginal {
			if token == "" || token == original || (s.pairs[token] != "" && s.pairs[token] != original) {
				return nil, errUnsupportedEvent
			}
			if _, exists := s.pairs[token]; !exists {
				s.pairBytes += len(token) + len(original)
				if s.pairBytes > 16<<20 || len(s.pairs) >= 65536 {
					return nil, errUnsupportedEvent
				}
				s.pairs[token] = original
				req.RememberCredential(token, original)
			}
		}
		return result.MaskedText, nil
	}
	return v, nil
}
