package server

import "net/http"

// The ServerInterface methods no slice has implemented yet. Each answers
// 501 in the error shape so the route exists, the auth middleware guards
// it and a client sees a stable code rather than a 404. A slice that
// implements an operation deletes its method here and adds the real one
// beside the code it calls.

// PrepareKeyRotation implements ServerInterface. Step 8.1.
func (s *server) PrepareKeyRotation(w http.ResponseWriter, r *http.Request, _ FQDN, _ PrepareKeyRotationParams) {
	notImplemented(w, r)
}
