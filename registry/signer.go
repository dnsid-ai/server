package registry

// EntitySigner holds the entity key: the key that signs every record this
// registry publishes and whose public half is served as the entity key
// document. It is defined here because the registry is its consumer; the
// plugins under components/signer implement it.
type EntitySigner interface {
	// PublicJWK returns the public key as the entity key document serves
	// it. Its kid is what a verifier matches the record's signature to.
	PublicJWK() PublicJWK
	// Sign returns the bare Ed25519 signature over message.
	Sign(message []byte) ([]byte, error)
}
