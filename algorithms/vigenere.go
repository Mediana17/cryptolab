package algorithms

import "errors"

var errEmptyVigenereKey = errors.New("vigenere key must contain at least one ASCII letter")

// vigenereLetters converts ASCII letters to A-Z and discards all other bytes.
func vigenereLetters(s string) []byte {
	letters := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			letters = append(letters, c-'a'+'A')
		case c >= 'A' && c <= 'Z':
			letters = append(letters, c)
		}
	}
	return letters
}

// VigenereEncrypt encrypts ASCII alphabetic characters using the standard
// 26-letter Vigenere cipher. Non-ASCII-letter bytes are discarded.
func VigenereEncrypt(plaintext, key string) (string, error) {
	return vigenereTransform(plaintext, key, false)
}

// VigenereDecrypt decrypts ASCII alphabetic characters using the standard
// 26-letter Vigenere cipher. Non-ASCII-letter bytes are discarded.
func VigenereDecrypt(ciphertext, key string) (string, error) {
	return vigenereTransform(ciphertext, key, true)
}

func vigenereTransform(input, key string, decrypt bool) (string, error) {
	keyLetters := vigenereLetters(key)
	if len(keyLetters) == 0 {
		return "", errEmptyVigenereKey
	}

	inputLetters := vigenereLetters(input)
	output := make([]byte, len(inputLetters))
	for i, c := range inputLetters {
		pOrC := int(c - 'A')
		k := int(keyLetters[i%len(keyLetters)] - 'A')
		if decrypt {
			output[i] = byte((pOrC-k+26)%26) + 'A'
		} else {
			output[i] = byte((pOrC+k)%26) + 'A'
		}
	}
	return string(output), nil
}
