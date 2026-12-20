package algorithms

import "testing"

func TestVigenereEncryptExample(t *testing.T) {
	got, err := VigenereEncrypt("ATTACKATDAWN", "LEMON")
	if err != nil {
		t.Fatalf("VigenereEncrypt returned error: %v", err)
	}
	if want := "LXFOPVEFRNHR"; got != want {
		t.Errorf("VigenereEncrypt() = %q, want %q", got, want)
	}
}

func TestVigenereDecryptExample(t *testing.T) {
	got, err := VigenereDecrypt("LXFOPVEFRNHR", "LEMON")
	if err != nil {
		t.Fatalf("VigenereDecrypt returned error: %v", err)
	}
	if want := "ATTACKATDAWN"; got != want {
		t.Errorf("VigenereDecrypt() = %q, want %q", got, want)
	}
}

func TestVigenereNormalizesAndFilters(t *testing.T) {
	got, err := VigenereEncrypt("Attack, at dawn! 123", "lemon")
	if err != nil {
		t.Fatalf("VigenereEncrypt returned error: %v", err)
	}
	if want := "LXFOPVEFRNHR"; got != want {
		t.Errorf("VigenereEncrypt() = %q, want %q", got, want)
	}
}

func TestVigenereRejectsKeyWithoutLetters(t *testing.T) {
	for _, key := range []string{"", "123 !?"} {
		if _, err := VigenereEncrypt("ATTACK", key); err == nil {
			t.Errorf("VigenereEncrypt with key %q returned no error", key)
		}
		if _, err := VigenereDecrypt("LXFOPV", key); err == nil {
			t.Errorf("VigenereDecrypt with key %q returned no error", key)
		}
	}
}
