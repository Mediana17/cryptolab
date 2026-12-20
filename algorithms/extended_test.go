package algorithms

import (
	"bytes"
	"testing"
	"unicode/utf8"
)

func TestExtendedEncrypt(t *testing.T) {
	got, err := ExtendedEncrypt([]byte{0, 1, 255}, []byte{1, 2})
	if err != nil {
		t.Fatalf("ExtendedEncrypt returned error: %v", err)
	}
	if want := []byte{1, 3, 0}; !bytes.Equal(got, want) {
		t.Errorf("ExtendedEncrypt() = %v, want %v", got, want)
	}
}

func TestExtendedDecrypt(t *testing.T) {
	got, err := ExtendedDecrypt([]byte{1, 3, 0}, []byte{1, 2})
	if err != nil {
		t.Fatalf("ExtendedDecrypt returned error: %v", err)
	}
	if want := []byte{0, 1, 255}; !bytes.Equal(got, want) {
		t.Errorf("ExtendedDecrypt() = %v, want %v", got, want)
	}
}

func TestExtendedRoundTrip(t *testing.T) {
	data := []byte("Binary\x00 payload\xff\xfe\x01")
	key := []byte("key bytes")
	ciphertext, err := ExtendedEncrypt(data, key)
	if err != nil {
		t.Fatalf("ExtendedEncrypt returned error: %v", err)
	}
	got, err := ExtendedDecrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("ExtendedDecrypt returned error: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("round-trip mismatch: got %v, want %v", got, data)
	}
}

func TestExtendedUTF8TextRoundTrip(t *testing.T) {
	plaintext := []byte("Halo Dunia 123!")
	key := []byte("ABC")
	ciphertext, err := ExtendedEncrypt(plaintext, key)
	if err != nil {
		t.Fatalf("ExtendedEncrypt returned error: %v", err)
	}
	decrypted, err := ExtendedDecrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("ExtendedDecrypt returned error: %v", err)
	}
	if !utf8.Valid(decrypted) {
		t.Fatal("decrypted text should remain valid UTF-8")
	}
	if got := string(decrypted); got != string(plaintext) {
		t.Errorf("decrypted text = %q, want %q", got, plaintext)
	}
}

func TestExtendedBinaryRoundTripRemainsBytes(t *testing.T) {
	plaintext := []byte{0xff, 0xfe, 0x00, 0x81}
	key := []byte("ABC")
	ciphertext, err := ExtendedEncrypt(plaintext, key)
	if err != nil {
		t.Fatalf("ExtendedEncrypt returned error: %v", err)
	}
	decrypted, err := ExtendedDecrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("ExtendedDecrypt returned error: %v", err)
	}
	if utf8.Valid(decrypted) {
		t.Fatal("expected binary sample not to be valid UTF-8")
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted bytes = %v, want %v", decrypted, plaintext)
	}
}

func TestExtendedAllByteValues(t *testing.T) {
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	key := []byte{0, 1, 127, 128, 254, 255}
	ciphertext, err := ExtendedEncrypt(data, key)
	if err != nil {
		t.Fatalf("ExtendedEncrypt returned error: %v", err)
	}
	got, err := ExtendedDecrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("ExtendedDecrypt returned error: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("round-trip did not preserve all byte values 0-255")
	}
}

func TestExtendedBinaryFileBytes(t *testing.T) {
	// Representative binary content: NULs, invalid UTF-8, and high bytes.
	original := []byte{0x00, 0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe, 0x00, 0x10}
	key := []byte{0x00, 0xff, 0x35}
	encrypted, err := ExtendedEncrypt(original, key)
	if err != nil {
		t.Fatalf("ExtendedEncrypt returned error: %v", err)
	}
	decrypted, err := ExtendedDecrypt(encrypted, key)
	if err != nil {
		t.Fatalf("ExtendedDecrypt returned error: %v", err)
	}
	if !bytes.Equal(decrypted, original) {
		t.Fatalf("binary round-trip mismatch: got %v, want %v", decrypted, original)
	}
}

func TestExtendedRejectsEmptyKey(t *testing.T) {
	if _, err := ExtendedEncrypt([]byte("data"), nil); err == nil {
		t.Error("ExtendedEncrypt with empty key returned no error")
	}
	if _, err := ExtendedDecrypt([]byte("data"), []byte{}); err == nil {
		t.Error("ExtendedDecrypt with empty key returned no error")
	}
}
