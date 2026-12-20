package algorithms

import (
	"strconv"
	"strings"
	"testing"
)

const (
	hillTwoByTwoKey     = "3,3;2,5"
	hillThreeByThreeKey = "17,17,5;21,18,21;2,2,19"
)

func TestHillEncryptTwoByTwo(t *testing.T) {
	got, err := HillEncrypt("HELP", hillTwoByTwoKey)
	if err != nil {
		t.Fatalf("HillEncrypt returned error: %v", err)
	}
	if want := "HIAT"; got != want {
		t.Errorf("HillEncrypt() = %q, want %q", got, want)
	}
}

func TestHillDecryptTwoByTwo(t *testing.T) {
	got, err := HillDecrypt("HIAT", hillTwoByTwoKey)
	if err != nil {
		t.Fatalf("HillDecrypt returned error: %v", err)
	}
	if want := "HELP"; got != want {
		t.Errorf("HillDecrypt() = %q, want %q", got, want)
	}
}

func TestHillEncryptLectureExample(t *testing.T) {
	got, err := HillEncrypt("PAYMOREMONEY", hillThreeByThreeKey)
	if err != nil {
		t.Fatalf("HillEncrypt returned error: %v", err)
	}
	if want := "LNSHDLEWMTRW"; got != want {
		t.Errorf("HillEncrypt() = %q, want %q", got, want)
	}
}

func TestHillDecryptLectureExample(t *testing.T) {
	got, err := HillDecrypt("LNSHDLEWMTRW", hillThreeByThreeKey)
	if err != nil {
		t.Fatalf("HillDecrypt returned error: %v", err)
	}
	if want := "PAYMOREMONEY"; got != want {
		t.Errorf("HillDecrypt() = %q, want %q", got, want)
	}
}

func TestHillRoundTrip(t *testing.T) {
	plaintext := "Cryptography"
	ciphertext, err := HillEncrypt(plaintext, hillThreeByThreeKey)
	if err != nil {
		t.Fatalf("HillEncrypt returned error: %v", err)
	}
	got, err := HillDecrypt(ciphertext, hillThreeByThreeKey)
	if err != nil {
		t.Fatalf("HillDecrypt returned error: %v", err)
	}
	if want := "CRYPTOGRAPHY"; got != want {
		t.Errorf("round-trip = %q, want %q", got, want)
	}
}

func TestHillPadsIncompleteBlocksWithX(t *testing.T) {
	ciphertext, err := HillEncrypt("CAT", hillTwoByTwoKey)
	if err != nil {
		t.Fatalf("HillEncrypt returned error: %v", err)
	}
	if len(ciphertext) != 4 {
		t.Fatalf("ciphertext length = %d, want 4", len(ciphertext))
	}
	got, err := HillDecrypt(ciphertext, hillTwoByTwoKey)
	if err != nil {
		t.Fatalf("HillDecrypt returned error: %v", err)
	}
	if want := "CATX"; got != want {
		t.Errorf("decrypted padded plaintext = %q, want %q", got, want)
	}
}

func TestHillPadsToThreeByThreeBlocks(t *testing.T) {
	ciphertext, err := HillEncrypt("HELLO", hillThreeByThreeKey)
	if err != nil {
		t.Fatalf("HillEncrypt returned error: %v", err)
	}
	got, err := HillDecrypt(ciphertext, hillThreeByThreeKey)
	if err != nil {
		t.Fatalf("HillDecrypt returned error: %v", err)
	}
	if want := "HELLOX"; got != want {
		t.Errorf("decrypted padded plaintext = %q, want %q", got, want)
	}
}

func TestHillFiltersNonLettersAndNormalizesCase(t *testing.T) {
	got, err := HillEncrypt("Pay! more 123 money?", hillThreeByThreeKey)
	if err != nil {
		t.Fatalf("HillEncrypt returned error: %v", err)
	}
	if want := "LNSHDLEWMTRW"; got != want {
		t.Errorf("HillEncrypt() = %q, want %q", got, want)
	}
}

func TestHillRejectsInvalidMatrices(t *testing.T) {
	for _, key := range []string{
		"",
		" ",
		"1",
		"1,2,3,4;5,6,7,8;9,10,11,12;13,14,15,16",
		"1,2;3",
		"1,2;3,4,5",
		"1,x;3,4",
		"1,2;;3,4",
	} {
		t.Run(key, func(t *testing.T) {
			if _, err := HillEncrypt("HELLO", key); err == nil {
				t.Errorf("HillEncrypt with key %q returned no error", key)
			}
			if _, err := HillDecrypt("HIAT", key); err == nil {
				t.Errorf("HillDecrypt with key %q returned no error", key)
			}
		})
	}
}

func TestHillRejectsNonInvertibleMatrices(t *testing.T) {
	for _, key := range []string{
		"2,0;0,1",
		"1,2,3;2,4,6;0,0,1",
	} {
		if _, err := HillEncrypt("HELLO", key); err == nil {
			t.Errorf("HillEncrypt with key %q returned no error", key)
		}
		if _, err := HillDecrypt("HIAT", key); err == nil {
			t.Errorf("HillDecrypt with key %q returned no error", key)
		}
	}
}

func TestHillRejectsCiphertextNotAlignedToBlocks(t *testing.T) {
	if _, err := HillDecrypt("ABC", hillTwoByTwoKey); err == nil {
		t.Fatal("HillDecrypt with a partial block returned no error")
	}
}

func TestHillSupportsNegativeAndLargeMatrixValues(t *testing.T) {
	standard, err := HillEncrypt("HELP", hillTwoByTwoKey)
	if err != nil {
		t.Fatalf("HillEncrypt with standard key returned error: %v", err)
	}

	for _, key := range []string{
		"-23,-23;-24,-21",
		largeHillKeyValue(3) + "," + largeHillKeyValue(3) + ";" +
			largeHillKeyValue(2) + "," + largeHillKeyValue(5),
	} {
		got, err := HillEncrypt("HELP", key)
		if err != nil {
			t.Fatalf("HillEncrypt with key %q returned error: %v", key, err)
		}
		if got != standard {
			t.Errorf("HillEncrypt with key %q = %q, want %q", key, got, standard)
		}
	}
}

func largeHillKeyValue(value int) string {
	return "26" + strings.Repeat("0", 30) + strconv.Itoa(value)
}

func TestHillInverseTwoByTwo(t *testing.T) {
	parsed, err := parseHillKey(hillTwoByTwoKey)
	if err != nil {
		t.Fatalf("parseHillKey returned error: %v", err)
	}
	want := [3][3]int64{
		{15, 17},
		{20, 9},
	}
	if parsed.inverse != want {
		t.Errorf("inverse = %v, want %v", parsed.inverse, want)
	}
}
