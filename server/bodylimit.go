package server

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"net/http"
)

// DefaultMaxRequestBytes is the largest request body accepted when
// Deps sets none, far above any request the contract defines.
const DefaultMaxRequestBytes = 1 << 20

// limitBody answers 413 to a request whose body is over maxBytes, before
// next runs. A body sent without a length is read into memory first, up to
// the limit.
func limitBody(maxBytes int64, codes ErrorCodes, next http.Handler) http.Handler {
	maxBytes = cmp.Or(maxBytes, DefaultMaxRequestBytes)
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
