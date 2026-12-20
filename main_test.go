package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"kripto-uas/algorithms"
)

func TestExtendedFileRoundTrips(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		content  []byte
	}{
		{
			name:     "PDF",
			filename: "laporan.pdf",
			content:  []byte("%PDF-1.7\nexample pdf bytes\x00%%EOF\n"),
		},
		{
			name:     "PNG",
			filename: "gambar.png",
			content:  []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff},
		},
		{
			name:     "TXT",
			filename: "catatan.txt",
			content:  []byte("Teks dengan newline\r\nserta byte NUL: \x00"),
		},
		{
			name:     "binary",
			filename: "data.dat",
			content:  []byte{0x00, 0xff, 0x80, 0x7f, 0x42, 0x00, 0xc3, 0x28},
		},
	}
	key := []byte("metadata-test-key")

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			packed, originalName, err := packExtendedFile(tt.filename, tt.content)
			if err != nil {
				t.Fatalf("packExtendedFile returned error: %v", err)
			}
			ciphertext, err := algorithms.ExtendedEncrypt(packed, key)
			if err != nil {
				t.Fatalf("ExtendedEncrypt returned error: %v", err)
			}
			decryptedEnvelope, err := algorithms.ExtendedDecrypt(ciphertext, key)
			if err != nil {
				t.Fatalf("ExtendedDecrypt returned error: %v", err)
			}
			got, downloadName, isEnvelope, err := unpackExtendedFile(decryptedEnvelope)
			if err != nil {
				t.Fatalf("unpackExtendedFile returned error: %v", err)
			}
			if !isEnvelope {
				t.Fatal("decrypted file metadata envelope was not recognized")
			}
			if !bytes.Equal(got, tt.content) {
				t.Fatalf("file bytes differ after round-trip: got %v, want %v", got, tt.content)
			}
			if want := originalName[:len(originalName)-len(extension(originalName))] + "_decrypted" + extension(originalName); downloadName != want {
				t.Errorf("download name = %q, want %q", downloadName, want)
			}
		})
	}
}

func TestExtendedFileMetadataDoesNotExposeOriginalName(t *testing.T) {
	packed, _, err := packExtendedFile("laporan.pdf", []byte("data"))
	if err != nil {
		t.Fatalf("packExtendedFile returned error: %v", err)
	}
	key := []byte("secret")
	ciphertext, err := algorithms.ExtendedEncrypt(packed, key)
	if err != nil {
		t.Fatalf("ExtendedEncrypt returned error: %v", err)
	}
	if bytes.Contains(ciphertext, []byte("laporan.pdf")) {
		t.Fatal("original filename should be inside the encrypted payload")
	}
}

func TestExtendedFileMetadataSanitizesPath(t *testing.T) {
	packed, _, err := packExtendedFile(`../../secret\laporan.pdf`, []byte("pdf"))
	if err != nil {
		t.Fatalf("packExtendedFile returned error: %v", err)
	}
	ciphertext, err := algorithms.ExtendedEncrypt(packed, []byte("key"))
	if err != nil {
		t.Fatalf("ExtendedEncrypt returned error: %v", err)
	}
	decrypted, err := algorithms.ExtendedDecrypt(ciphertext, []byte("key"))
	if err != nil {
		t.Fatalf("ExtendedDecrypt returned error: %v", err)
	}
	_, downloadName, _, err := unpackExtendedFile(decrypted)
	if err != nil {
		t.Fatalf("unpackExtendedFile returned error: %v", err)
	}
	if downloadName != "laporan_decrypted.pdf" {
		t.Errorf("download name = %q, want %q", downloadName, "laporan_decrypted.pdf")
	}
}

func TestExtendedUploadDownloadPreservesOriginalExtension(t *testing.T) {
	original := []byte{0x00, 0xff, 'P', 'N', 'G', 0x89}
	key := "upload-test-key"
	encryptedResponse := postExtendedUpload(t, "/api/extended/encrypt", "gambar.png", original, key, "base64", "raw")
	if encryptedResponse.DownloadName != "gambar_encrypted.bin" {
		t.Fatalf("encrypted download name = %q", encryptedResponse.DownloadName)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encryptedResponse.Result)
	if err != nil {
		t.Fatalf("decode encrypted result: %v", err)
	}
	decryptedResponse := postExtendedUpload(t, "/api/extended/decrypt", "gambar_encrypted.bin", ciphertext, key, "base64", "raw")
	if decryptedResponse.DownloadName != "gambar_decrypted.png" {
		t.Fatalf("decrypted download name = %q, want %q", decryptedResponse.DownloadName, "gambar_decrypted.png")
	}
	decrypted, err := base64.StdEncoding.DecodeString(decryptedResponse.Result)
	if err != nil {
		t.Fatalf("decode decrypted result: %v", err)
	}
	if !bytes.Equal(decrypted, original) {
		t.Fatalf("downloaded file bytes differ: got %v, want %v", decrypted, original)
	}
}

func TestPlayfairHandlerReturnsResultAndKeySquare(t *testing.T) {
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/playfair/encrypt",
		bytes.NewBufferString(`{"text":"TEMUI IBU NANTI MALAM","key":"JALAN GANESHA SEPULUH"}`),
	)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(response)
	context.Request = request

	encryptPlayfair(context)
	if response.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d, body = %s", response.Code, response.Body.String())
	}

	var result cipherResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode response JSON: %v", err)
	}
	if result.Result != "ZBRSFYKUPGLGRKVSNLQV" {
		t.Errorf("result = %q, want %q", result.Result, "ZBRSFYKUPGLGRKVSNLQV")
	}
	wantMatrix := []string{"ALNGE", "SHPUB", "CDFIK", "MOQRT", "VWXYZ"}
	if len(result.Matrix) != len(wantMatrix) {
		t.Fatalf("matrix has %d rows, want %d", len(result.Matrix), len(wantMatrix))
	}
	for i := range wantMatrix {
		if result.Matrix[i] != wantMatrix[i] {
			t.Errorf("matrix row %d = %q, want %q", i, result.Matrix[i], wantMatrix[i])
		}
	}
}

func TestHomeIncludesCipherControls(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(response)
	context.Request = request

	showHome(context)
	if response.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, control := range [][]byte{
		[]byte(`CryptoLab — Classical Cryptography Simulator`),
		[]byte(`/static/style.css`),
		[]byte(`/static/script.js`),
		[]byte(`id="themeToggle"`),
		[]byte(`id="algorithm"`),
		[]byte(`id="matrixPanel"`),
	} {
		if !bytes.Contains(response.Body.Bytes(), control) {
			t.Errorf("home page does not include %q", control)
		}
	}
}

func TestRouterServesStaticAssetsAndKeepsCipherEndpoints(t *testing.T) {
	router := newRouter()
	for _, path := range []string{"/static/style.css", "/static/script.js"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("GET %s returned HTTP %d", path, response.Code)
		}
	}

	expected := map[string]bool{
		"POST /api/vigenere/encrypt": false,
		"POST /api/vigenere/decrypt": false,
		"POST /api/autokey/encrypt":  false,
		"POST /api/autokey/decrypt":  false,
		"POST /api/extended/encrypt": false,
		"POST /api/extended/decrypt": false,
		"POST /api/playfair/encrypt": false,
		"POST /api/playfair/decrypt": false,
		"POST /api/affine/encrypt":   false,
		"POST /api/affine/decrypt":   false,
		"POST /api/hill/encrypt":     false,
		"POST /api/hill/decrypt":     false,
	}
	for _, route := range router.Routes() {
		key := route.Method + " " + route.Path
		if _, exists := expected[key]; exists {
			expected[key] = true
		}
	}
	for route, found := range expected {
		if !found {
			t.Errorf("router is missing existing endpoint %s", route)
		}
	}
}

func TestAffineHandlers(t *testing.T) {
	tests := []struct {
		name    string
		handler gin.HandlerFunc
		text    string
		want    string
	}{
		{name: "encrypt", handler: encryptAffine, text: "KRIPTO", want: "CZOLNE"},
		{name: "decrypt", handler: decryptAffine, text: "CZOLNE", want: "KRIPTO"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(
				http.MethodPost,
				"/api/affine/"+tt.name,
				bytes.NewBufferString(`{"text":"`+tt.text+`","key":"7,10"}`),
			)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			context, _ := gin.CreateTestContext(response)
			context.Request = request

			tt.handler(context)
			if response.Code != http.StatusOK {
				t.Fatalf("HTTP status = %d, body = %s", response.Code, response.Body.String())
			}
			var result cipherResponse
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatalf("decode response JSON: %v", err)
			}
			if result.Result != tt.want {
				t.Errorf("result = %q, want %q", result.Result, tt.want)
			}
		})
	}
}

func TestHillHandlers(t *testing.T) {
	tests := []struct {
		name    string
		handler gin.HandlerFunc
		text    string
		want    string
	}{
		{name: "encrypt", handler: encryptHill, text: "HELP", want: "HIAT"},
		{name: "decrypt", handler: decryptHill, text: "HIAT", want: "HELP"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(
				http.MethodPost,
				"/api/hill/"+tt.name,
				bytes.NewBufferString(`{"text":"`+tt.text+`","key":"3,3;2,5"}`),
			)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			context, _ := gin.CreateTestContext(response)
			context.Request = request

			tt.handler(context)
			if response.Code != http.StatusOK {
				t.Fatalf("HTTP status = %d, body = %s", response.Code, response.Body.String())
			}
			var result cipherResponse
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatalf("decode response JSON: %v", err)
			}
			if result.Result != tt.want {
				t.Errorf("result = %q, want %q", result.Result, tt.want)
			}
		})
	}
}

func TestAlphabetCipherUploads(t *testing.T) {
	tests := []struct {
		name          string
		encryptPath   string
		decryptPath   string
		encrypt       gin.HandlerFunc
		decrypt       gin.HandlerFunc
		encryptMethod func(string, string) (string, error)
		decryptMethod func(string, string) (string, error)
		key           string
	}{
		{
			name:          "vigenere",
			encryptPath:   "/api/vigenere/encrypt",
			decryptPath:   "/api/vigenere/decrypt",
			encrypt:       encryptVigenere,
			decrypt:       decryptVigenere,
			encryptMethod: algorithms.VigenereEncrypt,
			decryptMethod: algorithms.VigenereDecrypt,
			key:           "LEMON",
		},
		{
			name:          "autokey",
			encryptPath:   "/api/autokey/encrypt",
			decryptPath:   "/api/autokey/decrypt",
			encrypt:       encryptAutoKey,
			decrypt:       decryptAutoKey,
			encryptMethod: algorithms.AutoKeyEncrypt,
			decryptMethod: algorithms.AutoKeyDecrypt,
			key:           "QUEENLY",
		},
		{
			name:          "playfair",
			encryptPath:   "/api/playfair/encrypt",
			decryptPath:   "/api/playfair/decrypt",
			encrypt:       encryptPlayfair,
			decrypt:       decryptPlayfair,
			encryptMethod: algorithms.PlayfairEncrypt,
			decryptMethod: algorithms.PlayfairDecrypt,
			key:           "JALAN GANESHA SEPULUH",
		},
		{
			name:          "affine",
			encryptPath:   "/api/affine/encrypt",
			decryptPath:   "/api/affine/decrypt",
			encrypt:       encryptAffine,
			decrypt:       decryptAffine,
			encryptMethod: algorithms.AffineEncrypt,
			decryptMethod: algorithms.AffineDecrypt,
			key:           "7,10",
		},
		{
			name:          "hill",
			encryptPath:   "/api/hill/encrypt",
			decryptPath:   "/api/hill/decrypt",
			encrypt:       encryptHill,
			decrypt:       decryptHill,
			encryptMethod: algorithms.HillEncrypt,
			decryptMethod: algorithms.HillDecrypt,
			key:           "3,3;2,5",
		},
	}
	const plaintext = "Attack, at 9 PM! café."

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encrypted, err := tt.encryptMethod(plaintext, tt.key)
			if err != nil {
				t.Fatalf("encrypt input for upload test: %v", err)
			}
			uploadResult := postCipherUpload(t, tt.encryptPath, "message.txt", plaintext, tt.key, tt.encrypt)
			if uploadResult.Result != encrypted {
				t.Errorf("uploaded encryption result = %q, want %q", uploadResult.Result, encrypted)
			}
			if uploadResult.DownloadName != "hasil_enkripsi.txt" {
				t.Errorf("encryption download name = %q, want hasil_enkripsi.txt", uploadResult.DownloadName)
			}

			decrypted, err := tt.decryptMethod(encrypted, tt.key)
			if err != nil {
				t.Fatalf("decrypt uploaded ciphertext: %v", err)
			}
			decryptResult := postCipherUpload(t, tt.decryptPath, "ciphertext.txt", encrypted, tt.key, tt.decrypt)
			if decryptResult.Result != decrypted {
				t.Errorf("uploaded decryption result = %q, want %q", decryptResult.Result, decrypted)
			}
			if decryptResult.DownloadName != "hasil_dekripsi.txt" {
				t.Errorf("decryption download name = %q, want hasil_dekripsi.txt", decryptResult.DownloadName)
			}
		})
	}
}

func TestAlphabetCipherUploadRejectsNonTextFiles(t *testing.T) {
	response := postCipherUploadStatus(t, "/api/vigenere/encrypt", "message.bin", "plain text", "KEY", encryptVigenere)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("HTTP status = %d, want %d; body = %s", response.Code, http.StatusBadRequest, response.Body.String())
	}
}

func postCipherUpload(t *testing.T, path, filename, content, key string, handler gin.HandlerFunc) cipherResponse {
	t.Helper()
	response := postCipherUploadStatus(t, path, filename, content, key, handler)
	if response.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d, body = %s", response.Code, response.Body.String())
	}
	var result cipherResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode response JSON: %v", err)
	}
	return result
}

func postCipherUploadStatus(t *testing.T, path, filename, content, key string, handler gin.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("key", key); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, path, &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(response)
	context.Request = request
	handler(context)
	return response
}

func postExtendedUpload(t *testing.T, path, filename string, content []byte, key, format, inputFormat string) cipherResponse {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("key", key); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("format", format); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("input_format", inputFormat); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, path, &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(response)
	context.Request = request
	if path == "/api/extended/encrypt" {
		encryptExtended(context)
	} else {
		decryptExtended(context)
	}
	if response.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d, body = %s", response.Code, response.Body.String())
	}
	var result cipherResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode response JSON: %v", err)
	}
	return result
}

func extension(filename string) string {
	_, ext := safeFileParts(filename)
	return ext
}
