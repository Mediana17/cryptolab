package algorithms

import (
	"strings"
	"testing"
)

func TestAffineEncryptLectureExample(t *testing.T) {
	got, err := AffineEncrypt("KRIPTO", "7,10")
	if err != nil {
		t.Fatalf("AffineEncrypt returned error: %v", err)
	}
	if want := "CZOLNE"; got != want {
		t.Errorf("AffineEncrypt() = %q, want %q", got, want)
	}
}

func TestAffineDecryptLectureExample(t *testing.T) {
	got, err := AffineDecrypt("CZOLNE", "7,10")
	if err != nil {
		t.Fatalf("AffineDecrypt returned error: %v", err)
	}
	if want := "KRIPTO"; got != want {
		t.Errorf("AffineDecrypt() = %q, want %q", got, want)
	}
}

func TestAffineRoundTrip(t *testing.T) {
	plaintext := "Cryptography, 2026!"
	ciphertext, err := AffineEncrypt(plaintext, "7,10")
	if err != nil {
		t.Fatalf("AffineEncrypt returned error: %v", err)
	}
	got, err := AffineDecrypt(ciphertext, "7,10")
	if err != nil {
		t.Fatalf("AffineDecrypt returned error: %v", err)
	}
	if want := "CRYPTOGRAPHY"; got != want {
		t.Errorf("round-trip = %q, want %q", got, want)
	}
}

func TestAffineFiltersNonLettersAndNormalizesCase(t *testing.T) {
	got, err := AffineEncrypt("Kr!ip 123-to?", "7,10")
	if err != nil {
		t.Fatalf("AffineEncrypt returned error: %v", err)
	}
	if want := "CZOLNE"; got != want {
		t.Errorf("AffineEncrypt() = %q, want %q", got, want)
	}
}

func TestAffineRejectsInvalidKeys(t *testing.T) {
	for _, key := range []string{
		"",
		" ",
		"7",
		"7,10,2",
		"seven,10",
		"7,ten",
		",10",
		"7,",
	} {
		t.Run(key, func(t *testing.T) {
			if _, err := AffineEncrypt("HELLO", key); err == nil {
				t.Errorf("AffineEncrypt with key %q returned no error", key)
			}
			if _, err := AffineDecrypt("WORLD", key); err == nil {
				t.Errorf("AffineDecrypt with key %q returned no error", key)
			}
		})
	}
}

func TestAffineRejectsNonInvertibleMultiplier(t *testing.T) {
	for _, a := range []string{"0", "2", "13", "26", "-4"} {
		if _, err := AffineEncrypt("HELLO", a+",10"); err == nil {
			t.Errorf("AffineEncrypt with a=%q returned no error", a)
		}
		if _, err := AffineDecrypt("WORLD", a+",10"); err == nil {
			t.Errorf("AffineDecrypt with a=%q returned no error", a)
		}
	}
}

func TestAffineSupportsNegativeAndLargeKeys(t *testing.T) {
	standard, err := AffineEncrypt("KRIPTO", "7,10")
	if err != nil {
		t.Fatalf("AffineEncrypt with standard key returned error: %v", err)
	}

	for _, key := range []string{"-19,-16", "33,36"} {
		got, err := AffineEncrypt("KRIPTO", key)
		if err != nil {
			t.Fatalf("AffineEncrypt with key %q returned error: %v", key, err)
		}
		if got != standard {
			t.Errorf("AffineEncrypt with key %q = %q, want %q", key, got, standard)
		}
	}

	largeA := "26" + strings.Repeat("0", 30) + "7"
	largeB := "26" + strings.Repeat("0", 30) + "10"
	got, err := AffineEncrypt("KRIPTO", largeA+","+largeB)
	if err != nil {
		t.Fatalf("AffineEncrypt with large key returned error: %v", err)
	}
	if got != standard {
		t.Errorf("AffineEncrypt with large key = %q, want %q", got, standard)
	}
}

func TestAffineModularInverse(t *testing.T) {
	inverse, err := affineModularInverse(7, 26)
	if err != nil {
		t.Fatalf("affineModularInverse returned error: %v", err)
	}
	if inverse != 15 {
		t.Errorf("affineModularInverse(7, 26) = %d, want 15", inverse)
	}
}
