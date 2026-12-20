package algorithms

import "testing"

func TestAutoKeyEncryptPaperExample(t *testing.T) {
	got, err := AutoKeyEncrypt("crypto is short for cryptography", "abcd")
	if err != nil {
		t.Fatalf("AutoKeyEncrypt returned error: %v", err)
	}
	if want := "CSASVFGHLVWJLMCIVWMGVFEGTDNP"; got != want {
		t.Errorf("AutoKeyEncrypt() = %q, want %q", got, want)
	}
}

func TestAutoKeyDecryptPaperExample(t *testing.T) {
	got, err := AutoKeyDecrypt("csasvfghlvwjlmcivwmgvfegtdnp", "abcd")
	if err != nil {
		t.Fatalf("AutoKeyDecrypt returned error: %v", err)
	}
	if want := "CRYPTOISSHORTFORCRYPTOGRAPHY"; got != want {
		t.Errorf("AutoKeyDecrypt() = %q, want %q", got, want)
	}
}

func TestAutoKeyRoundTrip(t *testing.T) {
	plaintext := "Attack, at dawn! 123"
	ciphertext, err := AutoKeyEncrypt(plaintext, "lemon")
	if err != nil {
		t.Fatalf("AutoKeyEncrypt returned error: %v", err)
	}
	got, err := AutoKeyDecrypt(ciphertext, "lemon")
	if err != nil {
		t.Fatalf("AutoKeyDecrypt returned error: %v", err)
	}
	if want := "ATTACKATDAWN"; got != want {
		t.Errorf("round-trip = %q, want %q", got, want)
	}
}

func TestAutoKeyShortAndLongKeys(t *testing.T) {
	tests := []struct {
		name string
		text string
		key  string
		want string
	}{
		{name: "short key", text: "ATTACKATDAWN", key: "LE", want: "LXTTVKCDDTZN"},
		{name: "long key is truncated", text: "ATTACK", key: "LEMONADE", want: "LXFOPK"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AutoKeyEncrypt(tt.text, tt.key)
			if err != nil {
				t.Fatalf("AutoKeyEncrypt returned error: %v", err)
			}
			if got != tt.want {
				t.Errorf("AutoKeyEncrypt() = %q, want %q", got, tt.want)
			}
			decrypted, err := AutoKeyDecrypt(got, tt.key)
			if err != nil {
				t.Fatalf("AutoKeyDecrypt returned error: %v", err)
			}
			if want := string(vigenereLetters(tt.text)); decrypted != want {
				t.Errorf("AutoKeyDecrypt() = %q, want normalized plaintext %q", decrypted, want)
			}
		})
	}
}

func TestAutoKeyRejectsKeyWithoutLetters(t *testing.T) {
	for _, key := range []string{"", "123 !?"} {
		if _, err := AutoKeyEncrypt("ATTACK", key); err == nil {
			t.Errorf("AutoKeyEncrypt with key %q returned no error", key)
		}
		if _, err := AutoKeyDecrypt("LXFOPV", key); err == nil {
			t.Errorf("AutoKeyDecrypt with key %q returned no error", key)
		}
	}
}
