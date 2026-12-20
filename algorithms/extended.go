package algorithms

import "errors"

var errEmptyExtendedKey = errors.New("extended vigenere key must not be empty")

// ExtendedEncrypt encrypts all input bytes using Extended Vigenere over Z/256Z.
func ExtendedEncrypt(data, key []byte) ([]byte, error) {
	return extendedTransform(data, key, false)
}

// ExtendedDecrypt decrypts all input bytes using Extended Vigenere over Z/256Z.
func ExtendedDecrypt(data, key []byte) ([]byte, error) {
	return extendedTransform(data, key, true)
}

func extendedTransform(data, key []byte, decrypt bool) ([]byte, error) {
	if len(key) == 0 {
		return nil, errEmptyExtendedKey
	}

	result := make([]byte, len(data))
	for i, value := range data {
		if decrypt {
			result[i] = byte((int(value) - int(key[i%len(key)]) + 256) % 256)
		} else {
			result[i] = byte((int(value) + int(key[i%len(key)])) % 256)
		}
	}
	return result, nil
}
