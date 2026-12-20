package algorithms

import "errors"

var errInvalidPlayfairKey = errors.New("playfair key must contain at least one ASCII letter")

type playfairPosition struct {
	row int
	col int
}

func PlayfairEncrypt(plaintext, key string) (string, error) {
	square, positions, err := buildPlayfairSquare(key)
	if err != nil {
		return "", err
	}

	plain := preparePlayfairPlaintext(plaintext)
	return playfairTransform(plain, square, positions, false), nil
}

func PlayfairDecrypt(ciphertext, key string) (string, error) {
	square, positions, err := buildPlayfairSquare(key)
	if err != nil {
		return "", err
	}

	cipher := playfairLetters(ciphertext)
	if len(cipher)%2 != 0 {
		return "", errors.New("playfair ciphertext must contain an even number of letters")
	}
	return playfairTransform(cipher, square, positions, true), nil
}

// PlayfairKeySquare returns the 5x5 key square as five row strings.
func PlayfairKeySquare(key string) ([5]string, error) {
	square, _, err := buildPlayfairSquare(key)
	if err != nil {
		return [5]string{}, err
	}

	var rows [5]string
	for i := range square {
		rows[i] = string(square[i][:])
	}
	return rows, nil
}

func buildPlayfairSquare(key string) ([5][5]byte, [26]playfairPosition, error) {
	var square [5][5]byte
	var positions [26]playfairPosition
	var used [26]bool
	letters := make([]byte, 0, 25)
	sawLetter := false

	for _, c := range []byte(key) {
		c = toUpperASCII(c)
		if c < 'A' || c > 'Z' {
			continue
		}
		sawLetter = true
		if c == 'J' {
			continue
		}
		index := c - 'A'
		if !used[index] {
			used[index] = true
			letters = append(letters, c)
		}
	}
	if !sawLetter {
		return square, positions, errInvalidPlayfairKey
	}

	for c := byte('A'); c <= 'Z'; c++ {
		if c == 'J' || used[c-'A'] {
			continue
		}
		letters = append(letters, c)
	}

	for i, c := range letters {
		row, col := i/5, i%5
		square[row][col] = c
		positions[c-'A'] = playfairPosition{row: row, col: col}
	}
	positions['J'-'A'] = positions['I'-'A']
	return square, positions, nil
}

func toUpperASCII(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

func playfairLetters(input string) []byte {
	letters := make([]byte, 0, len(input))
	for i := 0; i < len(input); i++ {
		c := toUpperASCII(input[i])
		if c < 'A' || c > 'Z' {
			continue
		}
		if c == 'J' {
			c = 'I'
		}
		letters = append(letters, c)
	}
	return letters
}

func preparePlayfairPlaintext(plaintext string) []byte {
	letters := playfairLetters(plaintext)
	pairs := make([]byte, 0, len(letters)+1)
	for i := 0; i < len(letters); {
		first := letters[i]
		if i+1 == len(letters) || letters[i+1] == first {
			filler := byte('X')
			if first == 'X' {
				filler = 'Q'
			}
			pairs = append(pairs, first, filler)
			i++
			continue
		}
		pairs = append(pairs, first, letters[i+1])
		i += 2
	}
	return pairs
}

func playfairTransform(input []byte, square [5][5]byte, positions [26]playfairPosition, decrypt bool) string {
	output := make([]byte, len(input))
	direction := 1
	if decrypt {
		direction = -1
	}

	for i := 0; i < len(input); i += 2 {
		first := positions[input[i]-'A']
		second := positions[input[i+1]-'A']
		switch {
		case first.row == second.row:
			output[i] = square[first.row][(first.col+direction+5)%5]
			output[i+1] = square[second.row][(second.col+direction+5)%5]
		case first.col == second.col:
			output[i] = square[(first.row+direction+5)%5][first.col]
			output[i+1] = square[(second.row+direction+5)%5][second.col]
		default:
			output[i] = square[first.row][second.col]
			output[i+1] = square[second.row][first.col]
		}
	}
	return string(output)
}
