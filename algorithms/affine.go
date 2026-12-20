package algorithms

import (
	"errors"
	"math/big"
	"strings"
)

var (
	errEmptyAffineKey   = errors.New("affine key must not be empty; expected a,b")
	errInvalidAffineKey = errors.New("affine key must contain exactly two integers in a,b format")
	errInvalidAffineA   = errors.New("affine key multiplier a must be relatively prime to 26")
)

func AffineEncrypt(plaintext, key string) (string, error) {
	a, b, _, err := parseAffineKey(key)
	if err != nil {
		return "", err
	}

	letters := vigenereLetters(plaintext)
	output := make([]byte, len(letters))
	for i, letter := range letters {
		p := int64(letter - 'A')
		output[i] = byte((a*p+b)%26) + 'A'
	}
	return string(output), nil
}

func AffineDecrypt(ciphertext, key string) (string, error) {
	_, b, inverse, err := parseAffineKey(key)
	if err != nil {
		return "", err
	}

	letters := vigenereLetters(ciphertext)
	output := make([]byte, len(letters))
	for i, letter := range letters {
		c := int64(letter - 'A')
		output[i] = byte((inverse*(c-b+26))%26) + 'A'
	}
	return string(output), nil
}

func parseAffineKey(key string) (int64, int64, int64, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return 0, 0, 0, errEmptyAffineKey
	}

	parts := strings.Split(key, ",")
	if len(parts) != 2 {
		return 0, 0, 0, errInvalidAffineKey
	}
	aValue, ok := new(big.Int).SetString(strings.TrimSpace(parts[0]), 10)
	if !ok {
		return 0, 0, 0, errInvalidAffineKey
	}
	bValue, ok := new(big.Int).SetString(strings.TrimSpace(parts[1]), 10)
	if !ok {
		return 0, 0, 0, errInvalidAffineKey
	}

	modulus := big.NewInt(26)
	a := new(big.Int).Mod(aValue, modulus).Int64()
	b := new(big.Int).Mod(bValue, modulus).Int64()
	inverse, err := affineModularInverse(a, 26)
	if err != nil {
		return 0, 0, 0, errInvalidAffineA
	}
	return a, b, inverse, nil
}

func affineModularInverse(value, modulus int64) (int64, error) {
	oldR, r := modulus, value
	oldT, t := int64(0), int64(1)
	for r != 0 {
		quotient := oldR / r
		oldR, r = r, oldR-quotient*r
		oldT, t = t, oldT-quotient*t
	}
	if oldR != 1 {
		return 0, errors.New("value has no modular inverse")
	}
	if oldT < 0 {
		oldT += modulus
	}
	return oldT, nil
}
