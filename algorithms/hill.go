package algorithms

import (
	"errors"
	"math/big"
	"strings"
)

const hillModulus int64 = 26

var (
	errEmptyHillKey         = errors.New("hill key must not be empty")
	errInvalidHillKey       = errors.New("hill key must be a square 2x2 or 3x3 matrix of integers")
	errNonInvertibleHillKey = errors.New(
		"hill key matrix determinant must be relatively prime to 26",
	)
)

type hillKey struct {
	size    int
	matrix  [3][3]int64
	inverse [3][3]int64
}

func HillEncrypt(plaintext, key string) (string, error) {
	parsedKey, err := parseHillKey(key)
	if err != nil {
		return "", err
	}

	letters := vigenereLetters(plaintext)
	padding := (parsedKey.size - len(letters)%parsedKey.size) % parsedKey.size
	for i := 0; i < padding; i++ {
		letters = append(letters, 'X')
	}
	return hillTransform(letters, parsedKey.matrix, parsedKey.size), nil
}

func HillDecrypt(ciphertext, key string) (string, error) {
	parsedKey, err := parseHillKey(key)
	if err != nil {
		return "", err
	}

	letters := vigenereLetters(ciphertext)
	if len(letters)%parsedKey.size != 0 {
		return "", errors.New("hill ciphertext length must be a multiple of the key matrix size")
	}
	return hillTransform(letters, parsedKey.inverse, parsedKey.size), nil
}

func parseHillKey(key string) (hillKey, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return hillKey{}, errEmptyHillKey
	}

	rows := strings.Split(key, ";")
	if len(rows) != 2 && len(rows) != 3 {
		return hillKey{}, errInvalidHillKey
	}

	parsed := hillKey{size: len(rows)}
	for rowIndex, row := range rows {
		values := strings.Split(row, ",")
		if len(values) != parsed.size {
			return hillKey{}, errInvalidHillKey
		}
		for colIndex, value := range values {
			integer, ok := new(big.Int).SetString(strings.TrimSpace(value), 10)
			if !ok {
				return hillKey{}, errInvalidHillKey
			}
			parsed.matrix[rowIndex][colIndex] = new(big.Int).Mod(integer, big.NewInt(hillModulus)).Int64()
		}
	}

	determinant := hillDeterminant(parsed.matrix, parsed.size)
	determinantInverse, err := hillModularInverse(determinant, hillModulus)
	if err != nil {
		return hillKey{}, errNonInvertibleHillKey
	}
	parsed.inverse = hillInverseMatrix(parsed.matrix, parsed.size, determinantInverse)
	return parsed, nil
}

func hillTransform(input []byte, matrix [3][3]int64, size int) string {
	output := make([]byte, len(input))
	for offset := 0; offset < len(input); offset += size {
		for row := 0; row < size; row++ {
			sum := int64(0)
			for col := 0; col < size; col++ {
				sum += matrix[row][col] * int64(input[offset+col]-'A')
			}
			output[offset+row] = byte(hillMod(sum, hillModulus)) + 'A'
		}
	}
	return string(output)
}

func hillDeterminant(matrix [3][3]int64, size int) int64 {
	if size == 2 {
		return hillMod(matrix[0][0]*matrix[1][1]-matrix[0][1]*matrix[1][0], hillModulus)
	}

	a, b, c := matrix[0][0], matrix[0][1], matrix[0][2]
	d, e, f := matrix[1][0], matrix[1][1], matrix[1][2]
	g, h, i := matrix[2][0], matrix[2][1], matrix[2][2]
	determinant := a*(e*i-f*h) - b*(d*i-f*g) + c*(d*h-e*g)
	return hillMod(determinant, hillModulus)
}

func hillInverseMatrix(matrix [3][3]int64, size int, determinantInverse int64) [3][3]int64 {
	var inverse [3][3]int64
	if size == 2 {
		inverse[0][0] = matrix[1][1]
		inverse[0][1] = -matrix[0][1]
		inverse[1][0] = -matrix[1][0]
		inverse[1][1] = matrix[0][0]
		for row := 0; row < size; row++ {
			for col := 0; col < size; col++ {
				inverse[row][col] = hillMod(inverse[row][col]*determinantInverse, hillModulus)
			}
		}
		return inverse
	}

	a, b, c := matrix[0][0], matrix[0][1], matrix[0][2]
	d, e, f := matrix[1][0], matrix[1][1], matrix[1][2]
	g, h, i := matrix[2][0], matrix[2][1], matrix[2][2]
	adjugate := [3][3]int64{
		{e*i - f*h, c*h - b*i, b*f - c*e},
		{f*g - d*i, a*i - c*g, c*d - a*f},
		{d*h - e*g, b*g - a*h, a*e - b*d},
	}
	for row := range adjugate {
		for col := range adjugate[row] {
			inverse[row][col] = hillMod(adjugate[row][col]*determinantInverse, hillModulus)
		}
	}
	return inverse
}

func hillModularInverse(value, modulus int64) (int64, error) {
	oldR, r := modulus, hillMod(value, modulus)
	oldT, t := int64(0), int64(1)
	for r != 0 {
		quotient := oldR / r
		oldR, r = r, oldR-quotient*r
		oldT, t = t, oldT-quotient*t
	}
	if oldR != 1 {
		return 0, errors.New("value has no modular inverse")
	}
	return hillMod(oldT, modulus), nil
}

func hillMod(value, modulus int64) int64 {
	return ((value % modulus) + modulus) % modulus
}
