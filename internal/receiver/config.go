package receiver

import (
	"fmt"
	"os"
)

// MinSecretLength is the shortest signing secret the receiver will start with. HMAC-SHA256
// wants a key at least as long as its output, which is 32 bytes. An empty key would make
// every signature one that anybody can work out.
const MinSecretLength = 32

const defaultListenAddr = ":8081"

type Config struct {
	ListenAddr string
	Secret     []byte
}

func LoadConfig() (Config, error) {
	secret := os.Getenv("RECEIVER_SIGNING_SECRET")
	if len(secret) < MinSecretLength {
		// The message names the variable and never includes its value.
		return Config{}, fmt.Errorf("invalid configuration: RECEIVER_SIGNING_SECRET must be at least %d characters", MinSecretLength)
	}

	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}
	return Config{ListenAddr: listenAddr, Secret: []byte(secret)}, nil
}
