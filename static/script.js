const algorithmControl = document.getElementById("algorithm");
const textInput = document.getElementById("text");
const fileInput = document.getElementById("file");
const keyInput = document.getElementById("key");
const resultOutput = document.getElementById("result");
const statusMessage = document.getElementById("status");
const emptyResult = document.getElementById("emptyResult");
const matrixPanel = document.getElementById("matrixPanel");
const keyMatrix = document.getElementById("keyMatrix");
const downloadButton = document.getElementById("downloadButton");
const copyButton = document.getElementById("copyButton");
const encryptButton = document.getElementById("encryptButton");
const decryptButton = document.getElementById("decryptButton");
const themeToggle = document.getElementById("themeToggle");
const themeIcon = document.getElementById("themeIcon");
const themeLabel = document.getElementById("themeLabel");

let lastResult = null;
let isProcessing = false;
let requestSequence = 0;

function getSavedTheme() {
  try {
    return window.localStorage.getItem("cryptolab-theme") === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

function applyTheme(theme, persist = true) {
  const isDark = theme === "dark";
  document.documentElement.dataset.theme = isDark ? "dark" : "light";
  themeToggle.setAttribute("aria-pressed", String(isDark));
  themeToggle.setAttribute("aria-label", isDark ? "Aktifkan tema terang" : "Aktifkan tema gelap");
  themeToggle.title = isDark ? "Aktifkan tema terang" : "Aktifkan tema gelap";
  themeIcon.textContent = isDark ? "☼" : "☾";
  themeLabel.textContent = isDark ? "Terang" : "Gelap";
  document.querySelector('meta[name="theme-color"]').content = isDark ? "#1C1917" : "#F5F0E8";
  if (persist) {
    try {
      window.localStorage.setItem("cryptolab-theme", isDark ? "dark" : "light");
    } catch {
      setStatus("Tema berubah, tetapi preferensi tidak dapat disimpan di browser ini.", "info");
    }
  }
}

const algorithmDetails = {
  vigenere: {
    description: "Cipher substitusi polialfabetik yang menggeser setiap huruf berdasarkan huruf pada kunci. Hanya huruf A–Z yang diproses.",
    characterInfo: "Huruf diubah menjadi uppercase; angka, spasi, tanda baca, dan karakter selain A–Z dibuang.",
    keyLabel: "Kunci alfabet",
    keyPlaceholder: "Contoh: KUNCI",
    keyHint: "Masukkan kunci yang berisi setidaknya satu huruf A–Z.",
    fileHint: "File .txt UTF-8; karakter selain A–Z akan dibuang."
  },
  autokey: {
    description: "Varian Vigenere yang memperpanjang kunci awal menggunakan plaintext, sehingga aliran kunci bergantung pada pesan.",
    characterInfo: "Huruf diubah menjadi uppercase; angka, spasi, tanda baca, dan karakter selain A–Z dibuang.",
    keyLabel: "Kunci awal",
    keyPlaceholder: "Masukkan kunci awal",
    keyHint: "Kunci awal berisi huruf A–Z; plaintext memperpanjang kunci saat enkripsi.",
    fileHint: "File .txt UTF-8; karakter selain A–Z akan dibuang."
  },
  extended: {
    description: "Extended Vigenere bekerja pada byte 0–255. File teks maupun biner diproses tanpa membuang byte dan metadata nama file dipulihkan saat dekripsi.",
    characterInfo: "Teks dikodekan sebagai UTF-8; upload file mempertahankan seluruh byte asli.",
    keyLabel: "Kunci",
    keyPlaceholder: "Masukkan kunci",
    keyHint: "Kunci tidak boleh kosong. Gunakan format Base64 atau Hex untuk ciphertext teks.",
    fileHint: "Menerima file teks maupun biner hingga 32 MiB; dekripsi memulihkan nama dan ekstensi file.",
    fileAccept: ""
  },
  playfair: {
    description: "Cipher digraf yang mengenkripsi pasangan huruf menggunakan matriks kunci 5 × 5. Huruf I dan J berbagi satu sel.",
    characterInfo: "Huruf diubah menjadi uppercase, J menjadi I, lalu karakter selain A–Z dibuang. X/Q digunakan sebagai filler.",
    keyLabel: "Kunci Playfair",
    keyPlaceholder: "Masukkan kata atau frasa kunci",
    keyHint: "Kunci minimal memiliki satu huruf alfabet. Matriks 5 × 5 akan ditampilkan setelah proses.",
    fileHint: "File .txt UTF-8; karakter selain A–Z akan dibuang."
  },
  affine: {
    description: "Cipher substitusi affine memetakan setiap huruf dengan operasi linear modulo 26. Parameter a harus memiliki invers modulo 26.",
    characterInfo: "Huruf diubah menjadi uppercase; angka, spasi, tanda baca, dan karakter selain A–Z dibuang.",
    keyLabel: "Kunci a,b",
    keyPlaceholder: "Masukkan kunci a,b (contoh: 7,10)",
    keyHint: "Format: a,b. Nilai a harus relatif prima terhadap 26.",
    fileHint: "File .txt UTF-8; karakter selain A–Z akan dibuang."
  },
  hill: {
    description: "Cipher blok yang mengalikan vektor huruf dengan matriks kunci modulo 26. Matriks harus mempunyai invers modulo 26.",
    characterInfo: "Huruf diubah menjadi uppercase; karakter selain A–Z dibuang. X ditambahkan sebagai padding blok dan dipertahankan saat dekripsi.",
    keyLabel: "Matriks kunci",
    keyPlaceholder: "Masukkan matriks kunci Hill",
    keyHint: "2×2: 3,3;2,5  ·  3×3: 17,17,5;21,18,21;2,2,19. Matriks harus invertibel modulo 26.",
    fileHint: "File .txt UTF-8; karakter selain A–Z dibuang dan padding X dipertahankan."
  }
};

function setStatus(message, kind = "") {
  statusMessage.textContent = message;
  statusMessage.className = "status-message";
  if (kind) statusMessage.classList.add(kind);
}

function clearOutput() {
  requestSequence += 1;
  lastResult = null;
  resultOutput.value = "";
  resultOutput.hidden = true;
  emptyResult.hidden = false;
  matrixPanel.hidden = true;
  keyMatrix.replaceChildren();
  copyButton.disabled = true;
  downloadButton.disabled = true;
  setStatus("");
}

function updateAlgorithm() {
  const algorithm = algorithmControl.value;
  const details = algorithmDetails[algorithm];
  const isExtended = algorithm === "extended";

  document.getElementById("algorithmDescription").textContent = details.description;
  document.getElementById("characterInfo").textContent = details.characterInfo;
  document.getElementById("keyLabel").textContent = details.keyLabel;
  keyInput.placeholder = details.keyPlaceholder;
  document.getElementById("keyHint").textContent = details.keyHint;
  document.getElementById("fileHint").textContent = details.fileHint;
  fileInput.accept = details.fileAccept === undefined ? ".txt,text/plain" : details.fileAccept;
  document.getElementById("extendedOptions").hidden = !isExtended;
  document.getElementById("inputFormat").disabled = !isExtended;
  document.getElementById("format").disabled = !isExtended;
  document.getElementById("resultView").disabled = !isExtended;
  document.getElementById("fileName").textContent = "Pilih file untuk diproses";
  fileInput.value = "";
  clearOutput();
}

function renderMatrix(rows) {
  keyMatrix.replaceChildren();
  for (const row of rows) {
    for (const letter of row) {
      const cell = document.createElement("span");
      cell.className = "matrix-cell";
      cell.textContent = letter;
      keyMatrix.append(cell);
    }
  }
  matrixPanel.hidden = false;
}

function decodeResult(value, format) {
  if (format === "hex") {
    if (value.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(value)) {
      throw new Error("Respons HEX dari server tidak valid.");
    }
    const bytes = new Uint8Array(value.length / 2);
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }

  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let index = 0; index < bytes.length; index += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunkSize));
  }
  return btoa(binary);
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function renderExtendedResult() {
  if (!lastResult || lastResult.kind !== "extended") return;

  const view = document.getElementById("resultView").value;
  if (view === "plaintext" && lastResult.isText) {
    resultOutput.value = lastResult.text;
  } else {
    const format = view === "plaintext" ? lastResult.format : view;
    resultOutput.value = format === "hex"
      ? bytesToHex(lastResult.bytes)
      : bytesToBase64(lastResult.bytes);
  }
}

async function runCipher(action) {
  if (isProcessing) return;

  const algorithm = algorithmControl.value;
  const file = fileInput.files[0];
  const useFile = Boolean(file);
  const isExtended = algorithm === "extended";
  const input = useFile ? "" : textInput.value;

  clearOutput();
  const requestId = requestSequence;
  setStatus("Sedang memproses…");
  isProcessing = true;
  encryptButton.disabled = true;
  decryptButton.disabled = true;

  try {
    let response;
    if (isExtended) {
      const form = new FormData();
      const format = document.getElementById("format").value;
      form.append("key", keyInput.value);
      form.append("format", format);
      form.append("input_format", document.getElementById("inputFormat").value);
      if (useFile) {
        form.append("file", file);
      } else {
        form.append("text", input);
      }
      response = await fetch(`/api/extended/${action}`, {
        method: "POST",
        body: form
      });
    } else if (useFile) {
      const form = new FormData();
      form.append("key", keyInput.value);
      form.append("file", file);
      response = await fetch(`/api/${algorithm}/${action}`, {
        method: "POST",
        body: form
      });
    } else {
      response = await fetch(`/api/${algorithm}/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: input, key: keyInput.value })
      });
    }

    let data;
    try {
      data = await response.json();
    } catch {
      throw new Error("Server mengirim respons yang tidak dapat dibaca.");
    }
    if (requestId !== requestSequence) return;
    if (!response.ok) {
      throw new Error(data.error || "Permintaan gagal. Periksa input dan kunci.");
    }

    resultOutput.hidden = false;
    emptyResult.hidden = true;
    resultOutput.value = data.result;
    copyButton.disabled = false;
    downloadButton.disabled = false;

    if (isExtended) {
      const bytes = decodeResult(data.result, data.format);
      let decodedText = "";
      let isText = false;
      if (action === "decrypt" && !useFile) {
        try {
          decodedText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
          isText = true;
        } catch {
          isText = false;
        }
      }
      lastResult = {
        kind: "extended",
        bytes,
        format: data.format,
        text: decodedText,
        isText
      };
      document.getElementById("resultView").value = isText ? "plaintext" : data.format;
      renderExtendedResult();
      lastResult.downloadName = data.download_name || "hasil-extended-vigenere.bin";
      lastResult.isFile = useFile;
      if (action === "decrypt" && useFile) {
        setStatus(`File berhasil didekripsi sebagai byte.${data.download_name ? ` Nama hasil: ${data.download_name}` : ""}`, "success");
      } else if (action === "decrypt" && !isText) {
        setStatus("Hasil berisi data biner, bukan UTF-8. Byte tetap utuh dan dapat diunduh.", "success");
      } else if (action === "decrypt") {
        setStatus("Dekripsi berhasil. Plaintext UTF-8 ditampilkan langsung.", "success");
      } else {
        setStatus("Enkripsi berhasil. Ciphertext tersedia dalam format yang dipilih.", "success");
      }
    } else {
      lastResult = {
        kind: "text",
        text: data.result,
        downloadName: data.download_name || `hasil_${algorithm}_${action}.txt`
      };
      if (algorithm === "playfair" && Array.isArray(data.matrix)) {
        renderMatrix(data.matrix);
      }
      if (action === "decrypt" && algorithm === "playfair") {
        setStatus("Dekripsi berhasil. Filler dan padding tetap dipertahankan; X atau Q juga dapat merupakan huruf asli.", "success");
      } else if (action === "decrypt" && algorithm === "hill") {
        setStatus("Dekripsi berhasil. Padding X dipertahankan karena dapat menjadi bagian plaintext asli.", "success");
      } else {
        setStatus(`${action === "encrypt" ? "Enkripsi" : "Dekripsi"} berhasil.`, "success");
      }
    }
  } catch (error) {
    if (requestId === requestSequence) {
      clearOutput();
      setStatus(error instanceof Error ? error.message : "Terjadi kesalahan saat memproses pesan.", "error");
    }
  } finally {
    isProcessing = false;
    encryptButton.disabled = false;
    decryptButton.disabled = false;
  }
}

async function copyResult() {
  if (!lastResult) return;
  try {
    await navigator.clipboard.writeText(resultOutput.value);
    setStatus("Hasil berhasil disalin.", "success");
  } catch {
    resultOutput.focus();
    resultOutput.select();
    const copied = document.execCommand("copy");
    if (copied) {
      setStatus("Hasil berhasil disalin.", "success");
    } else {
      setStatus("Tidak dapat menyalin otomatis. Pilih dan salin teks hasil secara manual.", "error");
    }
  }
}

function downloadResult() {
  if (!lastResult) return;
  const isExtended = lastResult.kind === "extended";
  const content = isExtended ? lastResult.bytes : lastResult.text;
  const type = isExtended ? "application/octet-stream" : "text/plain;charset=utf-8";
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = lastResult.downloadName;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function resetForm() {
  algorithmControl.value = "vigenere";
  textInput.value = "";
  keyInput.value = "";
  fileInput.value = "";
  document.getElementById("format").value = "base64";
  document.getElementById("inputFormat").value = "raw";
  document.getElementById("resultView").value = "plaintext";
  document.getElementById("fileName").textContent = "Pilih file untuk diproses";
  updateAlgorithm();
  textInput.focus();
}

algorithmControl.addEventListener("change", updateAlgorithm);
textInput.addEventListener("input", clearOutput);
keyInput.addEventListener("input", clearOutput);
fileInput.addEventListener("change", () => {
  document.getElementById("fileName").textContent = fileInput.files[0]?.name || "Pilih file untuk diproses";
  clearOutput();
});
document.getElementById("format").addEventListener("change", clearOutput);
document.getElementById("inputFormat").addEventListener("change", clearOutput);
document.getElementById("resultView").addEventListener("change", renderExtendedResult);
encryptButton.addEventListener("click", () => runCipher("encrypt"));
decryptButton.addEventListener("click", () => runCipher("decrypt"));
copyButton.addEventListener("click", copyResult);
downloadButton.addEventListener("click", downloadResult);
document.getElementById("resetButton").addEventListener("click", resetForm);
themeToggle.addEventListener("click", () => {
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
});

applyTheme(getSavedTheme(), false);
updateAlgorithm();
