package algorithms

import "errors"

var errEmptyAutoKey = errors.New("auto-key must contain at least one ASCII letter")

// AutoKeyEncrypt encrypts ASCII alphabetic characters with plaintext Auto-Key
// Vigenere. The supplied key is followed by plaintext until it covers the
// message; a longer key is truncated to the message length.
func AutoKeyEncrypt(plaintext, key string) (string, error) {
	plain := vigenereLetters(plaintext)
	keyLetters := vigenereLetters(key)
	if len(keyLetters) == 0 {
		return "", errEmptyAutoKey
	}

	output := make([]byte, len(plain))
	for i, p := range plain {
		keyValue := 0
		if i < len(keyLetters) {
			keyValue = int(keyLetters[i] - 'A')
		} else {
			keyValue = int(plain[i-len(keyLetters)] - 'A')
		}
		output[i] = byte((int(p-'A')+keyValue)%26) + 'A'
	}
	return string(output), nil
}

// AutoKeyDecrypt decrypts ASCII alphabetic characters with plaintext Auto-Key
// Vigenere, extending the key with plaintext recovered earlier in the message.
func AutoKeyDecrypt(ciphertext, key string) (string, error) {
	cipher := vigenereLetters(ciphertext)
	keyLetters := vigenereLetters(key)
	if len(keyLetters) == 0 {
		return "", errEmptyAutoKey
	}

	plain := make([]byte, len(cipher))
	for i, c := range cipher {
		keyValue := 0
		if i < len(keyLetters) {
			keyValue = int(keyLetters[i] - 'A')
		} else {
			keyValue = int(plain[i-len(keyLetters)] - 'A')
		}
		plain[i] = byte((int(c-'A')-keyValue+26)%26) + 'A'
	}
	return string(plain), nil
}
