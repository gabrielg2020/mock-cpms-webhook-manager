package receiver

import (
	"strings"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	longEnough := strings.Repeat("s", 32)

	testCases := []struct {
		name     string
		env      map[string]string
		wantAddr string
		wantErr  bool
	}{
		{name: "listens on 8081 unless told otherwise", env: map[string]string{"RECEIVER_SIGNING_SECRET": longEnough}, wantAddr: ":8081"},
		{name: "reads the address from the environment", env: map[string]string{"RECEIVER_SIGNING_SECRET": longEnough, "LISTEN_ADDR": "127.0.0.1:9001"}, wantAddr: "127.0.0.1:9001"},
		{name: "will not start without a secret", env: map[string]string{}, wantErr: true},
		{name: "will not start with a short secret", env: map[string]string{"RECEIVER_SIGNING_SECRET": longEnough[1:]}, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv("RECEIVER_SIGNING_SECRET", "")
			t.Setenv("LISTEN_ADDR", "")
			for name, value := range testCase.env {
				t.Setenv(name, value)
			}

			cfg, err := LoadConfig()
			if testCase.wantErr {
				if err == nil {
					t.Fatal("LoadConfig accepted it, want an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.ListenAddr != testCase.wantAddr {
				t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, testCase.wantAddr)
			}
			if string(cfg.Secret) != longEnough {
				t.Error("Secret is not what RECEIVER_SIGNING_SECRET was set to")
			}
		})
	}
}

func TestAConfigErrorNamesTheVariableAndNotItsValue(t *testing.T) {
	t.Setenv("RECEIVER_SIGNING_SECRET", "short-value-marker")

	_, err := LoadConfig()
	if err == nil {
		t.Fatal("LoadConfig accepted a short secret")
	}
	if !strings.Contains(err.Error(), "RECEIVER_SIGNING_SECRET") {
		t.Errorf("error %q does not name the variable", err)
	}
	if strings.Contains(err.Error(), "short-value-marker") {
		t.Errorf("error %q repeats the value", err)
	}
}
