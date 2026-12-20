package algorithms

import "testing"

const playfairLectureKey = "JALAN GANESHA SEPULUH"

func TestPlayfairEncryptLectureExample(t *testing.T) {
	got, err := PlayfairEncrypt("TEMUI IBU NANTI MALAM", playfairLectureKey)
	if err != nil {
		t.Fatalf("PlayfairEncrypt returned error: %v", err)
	}
	if want := "ZBRSFYKUPGLGRKVSNLQV"; got != want {
		t.Errorf("PlayfairEncrypt() = %q, want %q", got, want)
	}
}

func TestPlayfairDecryptLectureExample(t *testing.T) {
	got, err := PlayfairDecrypt("ZB RS FY KU PG LG RK VS NL QV", playfairLectureKey)
	if err != nil {
		t.Fatalf("PlayfairDecrypt returned error: %v", err)
	}
	if want := "TEMUIXIBUNANTIMALAMX"; got != want {
		t.Errorf("PlayfairDecrypt() = %q, want %q", got, want)
	}
}

func TestPlayfairKeySquare(t *testing.T) {
	got, err := PlayfairKeySquare(playfairLectureKey)
	if err != nil {
		t.Fatalf("PlayfairKeySquare returned error: %v", err)
	}
	want := [5]string{"ALNGE", "SHPUB", "CDFIK", "MOQRT", "VWXYZ"}
	if got != want {
		t.Errorf("PlayfairKeySquare() = %q, want %q", got, want)
	}
}

func TestPlayfairKeyContainingOnlyJIsValid(t *testing.T) {
	if _, err := PlayfairKeySquare("J"); err != nil {
		t.Fatalf("PlayfairKeySquare with alphabetic J key returned error: %v", err)
	}
}

func TestPlayfairCombinesIAndJ(t *testing.T) {
	jCipher, err := PlayfairEncrypt("JIG", "KEYWORD")
	if err != nil {
		t.Fatalf("PlayfairEncrypt with J returned error: %v", err)
	}
	iCipher, err := PlayfairEncrypt("IIG", "KEYWORD")
	if err != nil {
		t.Fatalf("PlayfairEncrypt with I returned error: %v", err)
	}
	if jCipher != iCipher {
		t.Errorf("J and I should encrypt identically: J result %q, I result %q", jCipher, iCipher)
	}

	decrypted, err := PlayfairDecrypt(jCipher, "KEYWORD")
	if err != nil {
		t.Fatalf("PlayfairDecrypt returned error: %v", err)
	}
	if decrypted[0] != 'I' {
		t.Errorf("decrypted J should be represented as I, got %q", decrypted)
	}
}

func TestPlayfairSeparatesRepeatedLettersIncludingX(t *testing.T) {
	for _, plaintext := range []string{"BALLOON", "XXXX"} {
		t.Run(plaintext, func(t *testing.T) {
			prepared := preparePlayfairPlaintext(plaintext)
			for i := 0; i < len(prepared); i += 2 {
				if prepared[i] == prepared[i+1] {
					t.Fatalf("prepared text contains duplicate bigram %q in %q", prepared[i:i+2], prepared)
				}
			}
			if plaintext == "XXXX" && string(prepared) != "XQXQXQXQ" {
				t.Errorf("prepared repeated-X text = %q, want %q", prepared, "XQXQXQXQ")
			}
		})
	}
}

func TestPlayfairPadsOddPlaintext(t *testing.T) {
	if got, want := string(preparePlayfairPlaintext("CAT")), "CATX"; got != want {
		t.Errorf("prepared odd plaintext = %q, want %q", got, want)
	}
}

func TestPlayfairRejectsInvalidKey(t *testing.T) {
	for _, key := range []string{"", "123 !?"} {
		if _, err := PlayfairEncrypt("HELLO", key); err == nil {
			t.Errorf("PlayfairEncrypt with key %q returned no error", key)
		}
		if _, err := PlayfairDecrypt("AB", key); err == nil {
			t.Errorf("PlayfairDecrypt with key %q returned no error", key)
		}
	}
}

func TestPlayfairRejectsOddCiphertext(t *testing.T) {
	if _, err := PlayfairDecrypt("ABC", playfairLectureKey); err == nil {
		t.Fatal("PlayfairDecrypt with an odd number of letters returned no error")
	}
}

func TestPlayfairRoundTripAfterPreprocessing(t *testing.T) {
	plaintext := "Meet Jolly Xylophone!"
	ciphertext, err := PlayfairEncrypt(plaintext, "playfair example")
	if err != nil {
		t.Fatalf("PlayfairEncrypt returned error: %v", err)
	}
	got, err := PlayfairDecrypt(ciphertext, "playfair example")
	if err != nil {
		t.Fatalf("PlayfairDecrypt returned error: %v", err)
	}
	if want := string(preparePlayfairPlaintext(plaintext)); got != want {
		t.Errorf("round-trip = %q, want preprocessed plaintext %q", got, want)
	}
}
