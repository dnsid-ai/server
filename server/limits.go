package server

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"net/http"
)

// Limits caps how large a request body may be. The zero value accepts
// bodies up to DefaultMaxRequestBytes.
type Limits struct {
	// MaxRequestBytes is the largest request body the server reads. Zero
	// means DefaultMaxRequestBytes.
	MaxRequestBytes int64
}

// DefaultMaxRequestBytes is the largest request body accepted when
// Limits sets none, far above any request the contract defines.
const DefaultMaxRequestBytes = 1 << 20

// limit answers 413 to a request whose body is over the limit, before next
// runs. A body sent without a length is read into memory first, up to the
// limit.
func limit(l Limits, codes ErrorCodes, next http.Handler) http.Handler {
	maxBytes := cmp.Or(l.MaxRequestBytes, DefaultMaxRequestBytes)
	tooLarge := codes.body(keyRequestTooLarge, fmt.Sprintf("the request body is larger than %d bytes", maxBytes))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, tooLarge)
			return
		}
		if r.ContentLength < 0 {
			body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, codes.body(keyBadRequest, "reading the request body: "+err.Error()))
				return
			}
			if int64(len(body)) > maxBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, tooLarge)
				return
			}
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		}
		next.ServeHTTP(w, r)
	})
}
