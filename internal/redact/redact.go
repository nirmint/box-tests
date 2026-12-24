// Package redact is a stand-in for these tests: the real one takes secrets out of texts before they are written.
package redact

import "encoding/json"

func String(s string) string { return s }

func JSON(v any) ([]byte, error) { return json.Marshal(v) }
