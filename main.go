package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"kripto-uas/algorithms"
)

const maxUploadSize = 32 << 20 // 32 MiB

var fileEnvelopeMagic = []byte("KVFILE01")

type cipherRequest struct {
	Text string `json:"text" binding:"required"`
	Key  string `json:"key" binding:"required"`
}

type extendedRequest struct {
	Data   string `json:"data"`
	Key    string `json:"key"`
	Format string `json:"format"`
}

type cipherResponse struct {
	Result       string   `json:"result"`
	Format       string   `json:"format,omitempty"`
	DownloadName string   `json:"download_name,omitempty"`
	Matrix       []string `json:"matrix,omitempty"`
}

func main() {
	router := newRouter()

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	if err := router.Run(":" + port); err != nil {
		panic(err)
	}
}

func newRouter() *gin.Engine {
	router := gin.Default()
	router.Static("/static", "./static")
	router.GET("/", showHome)
	router.POST("/api/vigenere/encrypt", encryptVigenere)
	router.POST("/api/vigenere/decrypt", decryptVigenere)
	router.POST("/api/autokey/encrypt", encryptAutoKey)
	router.POST("/api/autokey/decrypt", decryptAutoKey)
	router.POST("/api/playfair/encrypt", encryptPlayfair)
	router.POST("/api/playfair/decrypt", decryptPlayfair)
	router.POST("/api/affine/encrypt", encryptAffine)
	router.POST("/api/affine/decrypt", decryptAffine)
	router.POST("/api/hill/encrypt", encryptHill)
	router.POST("/api/hill/decrypt", decryptHill)
	router.POST("/api/extended/encrypt", encryptExtended)
	router.POST("/api/extended/decrypt", decryptExtended)
	return router
}

func showHome(c *gin.Context) {
	c.File("static/index.html")
}

func encryptVigenere(c *gin.Context) {
	processCipher(c, algorithms.VigenereEncrypt)
}

func decryptVigenere(c *gin.Context) {
	processCipher(c, algorithms.VigenereDecrypt)
}

func encryptAutoKey(c *gin.Context) {
	processCipher(c, algorithms.AutoKeyEncrypt)
}

func decryptAutoKey(c *gin.Context) {
	processCipher(c, algorithms.AutoKeyDecrypt)
}

func encryptPlayfair(c *gin.Context) {
	processPlayfair(c, false)
}

func decryptPlayfair(c *gin.Context) {
	processPlayfair(c, true)
}

func encryptAffine(c *gin.Context) {
	processCipher(c, algorithms.AffineEncrypt)
}

func decryptAffine(c *gin.Context) {
	processCipher(c, algorithms.AffineDecrypt)
}

func encryptHill(c *gin.Context) {
	processCipher(c, algorithms.HillEncrypt)
}

func decryptHill(c *gin.Context) {
	processCipher(c, algorithms.HillDecrypt)
}

func processPlayfair(c *gin.Context, decrypt bool) {
	request, downloadName, err := readCipherRequest(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var result string
	if decrypt {
		result, err = algorithms.PlayfairDecrypt(request.Text, request.Key)
	} else {
		result, err = algorithms.PlayfairEncrypt(request.Text, request.Key)
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	matrix, err := algorithms.PlayfairKeySquare(request.Key)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, cipherResponse{Result: result, Matrix: matrix[:], DownloadName: downloadName})
}

func processCipher(c *gin.Context, transform func(string, string) (string, error)) {
	request, downloadName, err := readCipherRequest(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	result, err := transform(request.Text, request.Key)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, cipherResponse{Result: result, DownloadName: downloadName})
}

func readCipherRequest(c *gin.Context) (cipherRequest, string, error) {
	if !strings.HasPrefix(c.GetHeader("Content-Type"), "multipart/form-data") {
		var request cipherRequest
		if err := c.ShouldBindJSON(&request); err != nil {
			return cipherRequest{}, "", errors.New("JSON harus berisi text dan key, atau kirim multipart form")
		}
		return request, "", nil
	}

	if err := c.Request.ParseMultipartForm(maxUploadSize); err != nil {
		return cipherRequest{}, "", errors.New("form upload tidak valid")
	}
	request := cipherRequest{Key: c.PostForm("key")}
	if _, hasFile := c.Request.MultipartForm.File["file"]; !hasFile {
		request.Text = c.PostForm("text")
		return request, "", nil
	}

	file, header, err := c.Request.FormFile("file")
	if err != nil {
		return cipherRequest{}, "", errors.New("file upload tidak dapat dibaca")
	}
	defer file.Close()

	_, extension := safeFileParts(header.Filename)
	if !strings.EqualFold(extension, ".txt") {
		return cipherRequest{}, "", errors.New("upload untuk cipher alfabet-26 hanya menerima file .txt")
	}
	content, err := io.ReadAll(io.LimitReader(file, maxUploadSize+1))
	if err != nil {
		return cipherRequest{}, "", errors.New("gagal membaca file .txt")
	}
	if len(content) > maxUploadSize {
		return cipherRequest{}, "", errors.New("ukuran file melebihi batas 32 MiB")
	}
	if !utf8.Valid(content) {
		return cipherRequest{}, "", errors.New("isi file .txt harus berupa teks UTF-8")
	}
	request.Text = string(content)

	downloadName := "hasil_enkripsi.txt"
	if strings.HasSuffix(c.Request.URL.Path, "/decrypt") {
		downloadName = "hasil_dekripsi.txt"
	}
	return request, downloadName, nil
}

func encryptExtended(c *gin.Context) {
	processExtended(c, false)
}

func decryptExtended(c *gin.Context) {
	processExtended(c, true)
}

func processExtended(c *gin.Context, decrypt bool) {
	var data, key []byte
	var originalFileName string
	var format string
	var err error

	if err = c.Request.ParseMultipartForm(maxUploadSize); err == nil && c.Request.MultipartForm != nil {
		key = []byte(c.PostForm("key"))
		format = c.PostForm("format")
		inputFormat := c.PostForm("input_format")
		file, header, fileErr := c.Request.FormFile("file")
		if fileErr == nil {
			defer file.Close()
			originalFileName = sanitizeUploadedName(header.Filename)
			data, err = io.ReadAll(io.LimitReader(file, maxUploadSize+1))
			if err == nil && len(data) > maxUploadSize {
				err = errors.New("ukuran file melebihi batas 32 MiB")
			}
			if err == nil && decrypt && inputFormat != "" && inputFormat != "raw" {
				data, err = decodeExtended(data, inputFormat)
			}
		} else {
			data = []byte(c.PostForm("text"))
			if decrypt {
				data, err = decodeExtended(data, format)
			}
		}
	} else {
		err = nil
		var request extendedRequest
		if bindErr := c.ShouldBindJSON(&request); bindErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Kirim JSON {data,key,format} atau multipart form."})
			return
		}
		data, key, format = []byte(request.Data), []byte(request.Key), request.Format
		if decrypt {
			data, err = decodeExtended(data, format)
		}
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(key) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "kunci tidak boleh kosong"})
		return
	}
	if format == "" {
		format = "base64"
	}
	if format != "base64" && format != "hex" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "format harus base64 atau hex"})
		return
	}

	var result []byte
	var downloadName string
	if decrypt {
		result, err = algorithms.ExtendedDecrypt(data, key)
		if err == nil {
			var isEnvelope bool
			result, downloadName, isEnvelope, err = unpackExtendedFile(result)
			if err == nil && isEnvelope {
				// Metadata and file content were both encrypted in the envelope.
			} else if err == nil {
				downloadName = "hasil-extended-vigenere.bin"
			}
		}
	} else {
		if originalFileName != "" {
			data, downloadName, err = packExtendedFile(originalFileName, data)
		}
		if err == nil && downloadName != "" {
			downloadName = strings.TrimSuffix(downloadName, filepath.Ext(downloadName)) + "_encrypted.bin"
		}
		if err == nil {
			result, err = algorithms.ExtendedEncrypt(data, key)
		}
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	encoded := hex.EncodeToString(result)
	if format == "base64" {
		encoded = base64.StdEncoding.EncodeToString(result)
	}
	c.JSON(http.StatusOK, cipherResponse{Result: encoded, Format: format, DownloadName: downloadName})
}

// packExtendedFile places the original basename and extension inside the data
// that Extended Vigenere encrypts. No filename metadata is exposed in plaintext.
func packExtendedFile(filename string, data []byte) ([]byte, string, error) {
	stem, ext := safeFileParts(filename)
	nameBytes, extBytes := []byte(stem), []byte(ext)
	if len(nameBytes) > 65535 || len(extBytes) > 255 {
		return nil, "", errors.New("nama atau ekstensi file terlalu panjang")
	}

	checksum := sha256.Sum256(data)
	packed := make([]byte, 0, len(fileEnvelopeMagic)+2+1+8+len(checksum)+len(nameBytes)+len(extBytes)+len(data))
	packed = append(packed, fileEnvelopeMagic...)
	packed = binary.BigEndian.AppendUint16(packed, uint16(len(nameBytes)))
	packed = append(packed, byte(len(extBytes)))
	packed = binary.BigEndian.AppendUint64(packed, uint64(len(data)))
	packed = append(packed, checksum[:]...)
	packed = append(packed, nameBytes...)
	packed = append(packed, extBytes...)
	packed = append(packed, data...)
	return packed, stem + ext, nil
}

// unpackExtendedFile recognizes and validates the encrypted file envelope.
// Unwrapped input is returned untouched for backward compatibility.
func unpackExtendedFile(data []byte) ([]byte, string, bool, error) {
	const fixedHeader = 8 + 2 + 1 + 8 + sha256.Size
	if len(data) < len(fileEnvelopeMagic) || !strings.HasPrefix(string(data), string(fileEnvelopeMagic)) {
		return data, "", false, nil
	}
	if len(data) < fixedHeader {
		return nil, "", true, errors.New("metadata file terenkripsi tidak lengkap")
	}

	nameLen := int(binary.BigEndian.Uint16(data[8:10]))
	extLen := int(data[10])
	payloadLen := binary.BigEndian.Uint64(data[11:19])
	metadataEnd := uint64(fixedHeader + nameLen + extLen)
	if metadataEnd > uint64(len(data)) || payloadLen != uint64(len(data))-metadataEnd {
		return nil, "", true, errors.New("ukuran metadata file terenkripsi tidak valid")
	}
	checksum := data[19:fixedHeader]
	name := string(data[fixedHeader : fixedHeader+nameLen])
	ext := string(data[fixedHeader+nameLen : int(metadataEnd)])
	payload := data[int(metadataEnd):]
	actualChecksum := sha256.Sum256(payload)
	if !bytes.Equal(checksum, actualChecksum[:]) {
		return nil, "", true, errors.New("checksum file tidak cocok; kunci salah atau ciphertext rusak")
	}
	name, safeExt := safeFileParts(name + ext)
	if safeExt != ext {
		return nil, "", true, errors.New("ekstensi file dalam metadata tidak valid")
	}
	return payload, name + "_decrypted" + ext, true, nil
}

func sanitizeUploadedName(filename string) string {
	stem, ext := safeFileParts(filename)
	return stem + ext
}

func safeFileParts(filename string) (string, string) {
	filename = strings.ReplaceAll(filename, "\\", "/")
	base := filepath.Base(filename)
	base = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, base)
	if base == "" || base == "." || base == "/" {
		base = "file"
	}
	ext := filepath.Ext(base)
	if !validExtension(ext) {
		return base, ""
	}
	stem := strings.TrimSuffix(base, ext)
	if stem == "" || stem == "." || stem == ".." {
		stem = "file"
	}
	return stem, ext
}

func validExtension(ext string) bool {
	if len(ext) < 2 || len(ext) > 33 || ext[0] != '.' {
		return ext == ""
	}
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func decodeExtended(data []byte, format string) ([]byte, error) {
	switch format {
	case "base64":
		decoded := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
		n, err := base64.StdEncoding.Decode(decoded, data)
		if err != nil {
			return nil, errors.New("input Base64 tidak valid")
		}
		return decoded[:n], nil
	case "hex":
		decoded := make([]byte, hex.DecodedLen(len(data)))
		n, err := hex.Decode(decoded, data)
		if err != nil {
			return nil, errors.New("input HEX tidak valid")
		}
		return decoded[:n], nil
	case "raw":
		return data, nil
	default:
		return nil, errors.New("format input harus base64, hex, atau raw")
	}
}
