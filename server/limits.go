package server

import (
	"bytes"
	"cmp"
	"fmt"
	"hash/maphash"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/elastic/go-freelru"
	"golang.org/x/time/rate"
)

// Limits caps how large a request body may be and how often one client
// may call. The zero value accepts bodies up to DefaultMaxRequestBytes
// and sets no rate limit.
type Limits struct {
	// MaxRequestBytes is the largest request body the server reads. Zero
	// means DefaultMaxRequestBytes.
	MaxRequestBytes int64
	// Rate is how many requests a second one client may make on average.
	// Zero means no rate limit.
	Rate float64
	// Burst is how many requests one client may make at once. Zero means
	// Rate rounded up.
	Burst int
	// ClientIPHeader names the header, such as X-Forwarded-For, whose last
	// value is the client's address as the operator's proxy saw it. Empty
	// means the address of the connection.
	ClientIPHeader string
}

// DefaultMaxRequestBytes is the largest request body accepted when
// Limits sets none, far above any request the contract defines.
const DefaultMaxRequestBytes = 1 << 20

// rateLimitClients is how many clients the rate limit remembers; the one
// heard from least recently is forgotten first.
const rateLimitClients = 10_000

// limit answers 429 to a client over its rate and 413 to a request whose
// body is over the limit, before next runs. A body sent without a length
// is read into memory first, up to the limit.
func limit(l Limits, codes ErrorCodes, next http.Handler) http.Handler {
	maxBytes := cmp.Or(l.MaxRequestBytes, DefaultMaxRequestBytes)
	var clients *rateLimiter
	if l.Rate > 0 {
		clients = newRateLimiter(l)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if clients != nil && !clients.allow(r) {
			w.Header().Set("Retry-After", clients.retryAfter)
			writeJSON(w, http.StatusTooManyRequests, codes.body(keyRateLimited, "too many requests from this client"))
			return
		}
		tooLarge := codes.body(keyRequestTooLarge, fmt.Sprintf("the request body is larger than %d bytes", maxBytes))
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

// rateLimiter keeps a token bucket per client address.
type rateLimiter struct {
	mu         sync.Mutex
	clients    *freelru.LRU[string, *rate.Limiter]
	rate       rate.Limit
	burst      int
	header     string
	retryAfter string
}

var clientSeed = maphash.MakeSeed()

func newRateLimiter(l Limits) *rateLimiter {
	clients, err := freelru.New[string, *rate.Limiter](rateLimitClients, func(s string) uint32 {
		return uint32(maphash.String(clientSeed, s))
	})
	if err != nil {
		panic(err) // only for a zero size or a nil hash
	}
	return &rateLimiter{
		clients:    clients,
		rate:       rate.Limit(l.Rate),
		burst:      cmp.Or(l.Burst, int(math.Ceil(l.Rate))),
		header:     l.ClientIPHeader,
		retryAfter: strconv.Itoa(int(math.Ceil(1 / l.Rate))),
	}
}

// allow takes a token from the bucket of r's client.
func (rl *rateLimiter) allow(r *http.Request) bool {
	client := rl.clientIP(r)
	rl.mu.Lock()
	lim, ok := rl.clients.Get(client)
	if !ok {
		lim = rate.NewLimiter(rl.rate, rl.burst)
		rl.clients.Add(client, lim)
	}
	rl.mu.Unlock()
	return lim.Allow()
}

// clientIP is the last value of the configured header, or the host of the
// connection's address when there is no header.
func (rl *rateLimiter) clientIP(r *http.Request) string {
	if rl.header != "" {
		if values := r.Header.Values(rl.header); len(values) > 0 {
			last := values[len(values)-1]
			if i := strings.LastIndexByte(last, ','); i >= 0 {
				last = last[i+1:]
			}
			if ip := strings.TrimSpace(last); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
