package auth

import "crypto/rand"

// NewSessionKey returns a random key for a user: 26 characters holding 130 bits. Every
// session holds the key its user had at sign-in and stops working once the user has
// another, so giving a user a new key signs them out everywhere.
func NewSessionKey() string {
	return rand.Text()
}
