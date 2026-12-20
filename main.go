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
	router := gin.Default()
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

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	if err := router.Run(":" + port); err != nil {
		panic(err)
	}
}

func showHome(c *gin.Context) {
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(`<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kripto UAS</title><style>
body{font:16px system-ui,sans-serif;max-width:760px;margin:3rem auto;padding:0 1rem;color:#172033;background:#f5f7fb}
main{background:white;padding:2rem;border-radius:16px;box-shadow:0 8px 30px #17203314}label{display:block;margin:1rem 0 .35rem;font-weight:600}
textarea,input,select{box-sizing:border-box;width:100%;padding:.8rem;border:1px solid #cbd3df;border-radius:8px;font:inherit}textarea{min-height:130px}
.buttons{display:flex;gap:.75rem;margin-top:1rem}button{padding:.75rem 1rem;border:0;border-radius:8px;background:#2458d3;color:white;font-weight:600;cursor:pointer}
#status{min-height:1.5rem;color:#a32626}small{color:#596579}.extended-only{display:none}#keyMatrix{padding:1rem;background:#f5f7fb;border-radius:8px;font:1rem monospace;line-height:1.6}
</style></head><body><main><h1>Kripto UAS</h1>
<label for="algorithm">Algoritma</label><select id="algorithm" onchange="updateMode()"><option value="vigenere">Vigenere Standar</option><option value="autokey">Auto-Key Vigenere</option><option value="playfair">Playfair Cipher</option><option value="affine">Affine Cipher</option><option value="hill">Hill Cipher</option><option value="extended">Extended Vigenere (256 byte)</option></select>
<label for="text">Plaintext / Ciphertext</label><textarea id="text" placeholder="Masukkan teks"></textarea>
<label id="fileLabel" for="file">Atau pilih file</label><input id="file" type="file"><small id="fileHelp"></small>
<div id="extendedOptions" class="extended-only"><label for="format">Format tampilan hasil / ciphertext teks</label><select id="format"><option value="base64">Base64</option><option value="hex">Hex</option></select>
<label for="inputFormat">Format input saat dekripsi (file upload)</label><select id="inputFormat"><option value="raw">Byte mentah (file hasil download)</option><option value="base64">Base64</option><option value="hex">Hex</option></select>
<label for="resultView">Format tampilan hasil</label><select id="resultView"><option value="plaintext">Plaintext UTF-8</option><option value="base64">Base64</option><option value="hex">Hex</option></select>
<small>Input teks saat dekripsi ditafsirkan sebagai format Base64/Hex yang dipilih di atas. Upload file mentah untuk mendekripsi byte ciphertext secara langsung.</small></div>
<label for="key">Kunci</label><input id="key" placeholder="Masukkan kunci"><small id="keyHelp"></small>
<div class="buttons"><button onclick="run('encrypt')">Enkripsi</button><button onclick="run('decrypt')">Dekripsi</button><button id="download" onclick="downloadResult()" style="display:none">Download hasil</button></div>
<label for="result">Hasil</label><textarea id="result" readonly></textarea><p id="status" role="status"></p>
<div id="matrixPanel" hidden><label>Matriks kunci Playfair (5x5)</label><pre id="keyMatrix"></pre></div>
<div class="buttons"><button id="copy" onclick="copyResult()">Salin hasil</button></div>
<small>Vigenere standar, Auto-Key, Affine, dan Hill memproses huruf A-Z. Playfair menggabungkan I/J; hasil dekripsi Playfair mempertahankan filler. Hill menambahkan X untuk melengkapi blok dan mempertahankannya saat dekripsi. Extended Vigenere memproses seluruh byte 0-255.</small>
</main><script>
let lastBytes=null,lastDownloadName='hasil-extended-vigenere.bin',lastIsText=false,lastText='',lastFormat='base64',lastAction='',lastTextDownload=null,lastTextDownloadName='hasil.txt';
function updateMode(){const algorithm=document.getElementById('algorithm').value;const extended=algorithm==='extended';document.getElementById('extendedOptions').style.display=extended?'block':'none';document.getElementById('file').style.display='block';document.getElementById('fileLabel').textContent=extended?'Atau pilih file teks / biner':'Atau upload file teks (.txt)';document.getElementById('file').accept=extended?'':'.txt,text/plain';document.getElementById('fileHelp').textContent=extended?'Extended Vigenere memproses byte file.':'Cipher alfabet-26 hanya menerima file .txt UTF-8; karakter selain A-Z dibuang dan file biner tidak dapat dipulihkan.';document.getElementById('key').placeholder=algorithm==='affine'?'Masukkan kunci a,b (contoh: 7,10)':algorithm==='hill'?'Masukkan matriks kunci Hill':'Masukkan kunci';document.getElementById('keyHelp').textContent=algorithm==='hill'?'2x2: 3,3;2,5 | 3x3: 17,17,5;21,18,21;2,2,19':'';document.getElementById('download').style.display='none';document.getElementById('matrixPanel').hidden=true;lastBytes=null;lastTextDownload=null}
function decodeResult(value,format){if(format==='hex'){if(value.length%2)throw new Error('Panjang HEX tidak valid');const bytes=new Uint8Array(value.length/2);for(let i=0;i<bytes.length;i++){const b=parseInt(value.slice(i*2,i*2+2),16);if(Number.isNaN(b))throw new Error('HEX tidak valid');bytes[i]=b}return bytes}const raw=atob(value);return Uint8Array.from(raw,ch=>ch.charCodeAt(0))}
function bytesToBase64(bytes){let binary='';const size=0x8000;for(let i=0;i<bytes.length;i+=size)binary+=String.fromCharCode(...bytes.subarray(i,i+size));return btoa(binary)}
function bytesToHex(bytes){return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('')}
function renderExtendedResult(){if(!lastBytes)return;let view=document.getElementById('resultView').value;if(view==='plaintext'){if(lastIsText){document.getElementById('result').value=lastText;return}view=lastFormat}document.getElementById('result').value=view==='hex'?bytesToHex(lastBytes):bytesToBase64(lastBytes)}
async function runExisting(action){const status=document.getElementById('status');status.textContent='';lastBytes=null;lastIsText=false;document.getElementById('download').style.display='none';try{const algorithm=document.getElementById('algorithm').value;let response,data;if(algorithm==='extended'){const form=new FormData();const file=document.getElementById('file').files[0];const format=document.getElementById('format').value;form.append('key',document.getElementById('key').value);form.append('format',format);form.append('input_format',document.getElementById('inputFormat').value);if(file)form.append('file',file);else form.append('text',document.getElementById('text').value);response=await fetch('/api/extended/'+action,{method:'POST',body:form});data=await response.json();if(!response.ok)throw new Error(data.error||'Permintaan gagal');lastBytes=decodeResult(data.result,data.format);lastFormat=data.format;lastAction=action;lastDownloadName=data.download_name||'hasil-extended-vigenere.bin';const fileResult=Boolean(file)||(data.download_name&&data.download_name!=='hasil-extended-vigenere.bin');if(action==='decrypt'&&!fileResult){try{lastText=new TextDecoder('utf-8',{fatal:true}).decode(lastBytes);lastIsText=true}catch(_){lastIsText=false;status.textContent='Hasil dekripsi berupa data biner; tampilkan sebagai Base64/Hex atau unduh file.'}}else if(action==='decrypt'){status.textContent='File didekripsi sebagai byte; unduh untuk mempertahankan seluruh isi file.'}const view=document.getElementById('resultView');view.value=action==='decrypt'&&lastIsText?'plaintext':format;renderExtendedResult();document.getElementById('download').style.display='inline-block';return}const file=document.getElementById('file').files[0];if(file)throw new Error('Upload file hanya tersedia untuk Extended Vigenere');response=await fetch('/api/'+algorithm+'/'+action,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:document.getElementById('text').value,key:document.getElementById('key').value})});data=await response.json();if(!response.ok)throw new Error(data.error||'Permintaan gagal');document.getElementById('result').value=data.result}catch(error){status.textContent=error.message}}
async function run(action){const algorithm=document.getElementById('algorithm').value;const panel=document.getElementById('matrixPanel');panel.hidden=algorithm!=='playfair';if(algorithm!=='playfair'){return runExisting(action)}const status=document.getElementById('status');status.textContent='';document.getElementById('result').value='';try{const response=await fetch('/api/playfair/'+action,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:document.getElementById('text').value,key:document.getElementById('key').value})});const data=await response.json();if(!response.ok)throw new Error(data.error||'Permintaan gagal');document.getElementById('result').value=data.result;document.getElementById('keyMatrix').textContent=data.matrix.map(row=>row.split('').join(' ')).join('\n');if(action==='decrypt')status.textContent='Hasil dekripsi mempertahankan huruf filler/padding; X atau Q dapat berasal dari plaintext asli.'}catch(error){panel.hidden=true;status.textContent=error.message}}
document.getElementById('algorithm').addEventListener('change',()=>{document.getElementById('matrixPanel').hidden=true});
function downloadResult(){if(!lastBytes)return;const url=URL.createObjectURL(new Blob([lastBytes],{type:'application/octet-stream'}));const link=document.createElement('a');link.href=url;link.download=lastDownloadName;link.click();URL.revokeObjectURL(url)}
const runExtendedUI=run;
run=async function(action){const algorithm=document.getElementById('algorithm').value;if(algorithm==='extended'){lastTextDownload=null;return runExtendedUI(action)}const status=document.getElementById('status');const panel=document.getElementById('matrixPanel');panel.hidden=algorithm!=='playfair';status.textContent='';lastBytes=null;lastTextDownload=null;document.getElementById('download').style.display='none';try{const file=document.getElementById('file').files[0];let response;if(file){const form=new FormData();form.append('key',document.getElementById('key').value);form.append('file',file);response=await fetch('/api/'+algorithm+'/'+action,{method:'POST',body:form})}else{response=await fetch('/api/'+algorithm+'/'+action,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:document.getElementById('text').value,key:document.getElementById('key').value})})}const data=await response.json();if(!response.ok)throw new Error(data.error||'Permintaan gagal');document.getElementById('result').value=data.result;lastTextDownload=data.result;lastTextDownloadName=data.download_name||'hasil_'+algorithm+'_'+action+'.txt';if(algorithm==='playfair'){document.getElementById('keyMatrix').textContent=data.matrix.map(row=>row.split('').join(' ')).join('\n');if(action==='decrypt')status.textContent='Hasil dekripsi mempertahankan huruf filler/padding; X atau Q dapat berasal dari plaintext asli.'}else{panel.hidden=true;if(action==='decrypt'&&algorithm==='hill')status.textContent='Hasil dekripsi mempertahankan X padding.'}document.getElementById('download').style.display='inline-block'}catch(error){panel.hidden=true;status.textContent=error.message}};
const downloadExtendedResult=downloadResult;
downloadResult=function(){if(lastTextDownload!==null){const url=URL.createObjectURL(new Blob([lastTextDownload],{type:'text/plain;charset=utf-8'}));const link=document.createElement('a');link.href=url;link.download=lastTextDownloadName;link.click();URL.revokeObjectURL(url);return}downloadExtendedResult()};
async function copyResult(){try{await navigator.clipboard.writeText(document.getElementById('result').value);document.getElementById('status').textContent='Hasil disalin.'}catch(_){document.getElementById('status').textContent='Gagal menyalin hasil.'}}
document.getElementById('resultView').addEventListener('change',renderExtendedResult);
updateMode();
</script></body></html>`))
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
