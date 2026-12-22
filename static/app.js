// VigCrypt 256 — Frontend Logic (Light/Dark Theme + SVG Icons)

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

// --- Mode Gelap & Terang ---
const btnThemeToggle = $("#btn-theme-toggle");
const iconSun = $("#icon-sun");
const iconMoon = $("#icon-moon");
const themeLabel = $("#theme-label");

function syncThemeUI() {
  const isDark = document.documentElement.getAttribute("data-theme") === "dark";
  iconSun.classList.toggle("hidden", !isDark);
  iconMoon.classList.toggle("hidden", isDark);
  themeLabel.textContent = isDark ? "Mode Terang" : "Mode Gelap";
}

btnThemeToggle.addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const next = current === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("vigcrypt-theme", next);
  syncThemeUI();
});

syncThemeUI();

// --- Helper Umum ---
function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function generateRandomKey(length = 16) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*";
  const arr = new Uint32Array(length);
  crypto.getRandomValues(arr);
  return Array.from(arr, (n) => chars[n % chars.length]).join("");
}

function showAlert(el, msg, type = "error") {
  el.textContent = msg;
  el.className = `alert ${type}`;
}

function hideAlert(el) {
  el.className = "alert hidden";
  el.textContent = "";
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function isImageFilename(name) {
  return /\.(png|jpe?g|gif|webp|bmp)$/i.test(name || "");
}

function bindPasswordToggle(buttonEl, inputEl) {
  const syncEye = () => {
    const visible = inputEl.type === "text";
    buttonEl.querySelector(".eye-open").classList.toggle("hidden", visible);
    buttonEl.querySelector(".eye-closed").classList.toggle("hidden", !visible);
  };
  buttonEl.addEventListener("click", () => {
    inputEl.type = inputEl.type === "password" ? "text" : "password";
    syncEye();
  });
  return syncEye;
}

// --- Navigasi Tab ---
$$(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    $$(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b === btn);
      b.setAttribute("aria-selected", b === btn ? "true" : "false");
    });
    $$(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${target}`);
    });
  });
});

// ==========================================
// TAB 1: TEKS
// ==========================================
let textMode = "encrypt";

const textInput = $("#text-input");
const textOutput = $("#text-output");
const textKey = $("#text-key");
const textFormat = $("#text-format");
const textAlert = $("#text-alert");
const btnProcessText = $("#btn-process-text");
const processTextLabel = $("#process-text-label");
const btnCopyText = $("#btn-copy-text");
const copyTextLabel = $("#copy-text-label");
const btnSwapText = $("#btn-swap-text");
const swapTextLabel = $("#swap-text-label");

const syncTextEye = bindPasswordToggle($("#toggle-text-key"), textKey);

function updateTextModeUI() {
  const isEnc = textMode === "encrypt";
  $("#text-input-label").textContent = isEnc
    ? "Plaintext (Teks Asli)"
    : `Ciphertext (${textFormat.value.toUpperCase()})`;
  $("#text-output-label").textContent = isEnc
    ? `Ciphertext (${textFormat.value.toUpperCase()})`
    : "Plaintext (Hasil Dekripsi)";
  textInput.placeholder = isEnc
    ? "Ketik teks yang ingin dienkripsi di sini..."
    : `Tempelkan ciphertext format ${textFormat.value.toUpperCase()} di sini...`;
  processTextLabel.textContent = isEnc ? "Proses Enkripsi" : "Proses Dekripsi";
  swapTextLabel.textContent = isEnc ? "Uji Dekripsi" : "Uji Enkripsi";
}

$$("#text-mode-group .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    textMode = btn.dataset.mode;
    $$("#text-mode-group .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
    updateTextModeUI();
    hideAlert(textAlert);
  });
});

textFormat.addEventListener("change", updateTextModeUI);

textInput.addEventListener("input", () => {
  $("#text-input-count").textContent = `${textInput.value.length} karakter`;
});

$("#gen-text-key").addEventListener("click", () => {
  textKey.value = generateRandomKey(14);
  textKey.type = "text";
  syncTextEye();
});

$("#btn-sample-text").addEventListener("click", () => {
  textMode = "encrypt";
  $$("#text-mode-group .seg-btn").forEach((b) =>
    b.classList.toggle("active", b.dataset.mode === "encrypt")
  );
  updateTextModeUI();
  textKey.value = "KRIPTO2026";
  textKey.type = "text";
  syncTextEye();
  textInput.value = "Halo! Ini adalah uji coba enkripsi Extended Vigenere Cipher 256-Byte.";
  $("#text-input-count").textContent = `${textInput.value.length} karakter`;
  hideAlert(textAlert);
});

$("#btn-clear-text").addEventListener("click", () => {
  textInput.value = "";
  textOutput.value = "";
  $("#text-input-count").textContent = "0 karakter";
  $("#text-result-extra").classList.add("hidden");
  btnCopyText.disabled = true;
  btnSwapText.disabled = true;
  hideAlert(textAlert);
});

btnCopyText.addEventListener("click", async () => {
  if (!textOutput.value) return;
  try {
    await navigator.clipboard.writeText(textOutput.value);
    copyTextLabel.textContent = "Tersalin";
    setTimeout(() => (copyTextLabel.textContent = "Salin"), 1400);
  } catch {
    textOutput.select();
    document.execCommand("copy");
  }
});

btnSwapText.addEventListener("click", () => {
  if (!textOutput.value) return;
  textInput.value = textOutput.value;
  textOutput.value = "";
  $("#text-input-count").textContent = `${textInput.value.length} karakter`;
  textMode = textMode === "encrypt" ? "decrypt" : "encrypt";
  $$("#text-mode-group .seg-btn").forEach((b) =>
    b.classList.toggle("active", b.dataset.mode === textMode)
  );
  updateTextModeUI();
  btnCopyText.disabled = true;
  btnSwapText.disabled = true;
  hideAlert(textAlert);
});

btnProcessText.addEventListener("click", async () => {
  hideAlert(textAlert);
  const text = textInput.value;
  const key = textKey.value;
  const format = textFormat.value;

  if (!text) {
    showAlert(textAlert, "Teks input tidak boleh kosong.");
    return;
  }
  if (!key) {
    showAlert(textAlert, "Kunci (key) tidak boleh kosong.");
    return;
  }

  btnProcessText.disabled = true;
  try {
    const res = await fetch("/api/text/process", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: textMode, text, key, format }),
    });
    const data = await res.json();
    if (!res.ok) {
      showAlert(textAlert, data.error || "Terjadi kesalahan saat memproses teks.");
      return;
    }

    textOutput.value = data.output;
    btnCopyText.disabled = false;
    btnSwapText.disabled = false;

    $("#m-text-size").textContent = `${data.total_bytes} byte`;
    $("#m-text-time").textContent = `${data.elapsed_ms} ms`;
    $("#m-text-entropy").textContent = `${data.input_metrics.entropy} → ${data.output_metrics.entropy} bit`;
    $("#m-text-hash").textContent = data.output_metrics.sha256;

    $("#text-steps-note").textContent =
      data.total_bytes > data.steps.length
        ? `Menampilkan ${data.steps.length} dari ${data.total_bytes} byte`
        : `Menampilkan seluruh ${data.steps.length} byte`;

    const tbody = $("#text-steps-body");
    tbody.innerHTML = data.steps
      .map(
        (s) => `
      <tr>
        <td>${s.index}</td>
        <td><code>${escapeHtml(s.input_char)}</code></td>
        <td>${s.input_byte}</td>
        <td><code>${escapeHtml(s.key_char)}</code></td>
        <td>${s.key_byte}</td>
        <td><code>${escapeHtml(s.formula)}</code></td>
        <td><strong>${s.output_byte}</strong></td>
        <td><code>0x${s.output_hex}</code></td>
      </tr>`
      )
      .join("");

    $("#text-result-extra").classList.remove("hidden");
    showAlert(
      textAlert,
      textMode === "encrypt"
        ? "Enkripsi teks berhasil. Klik 'Uji Dekripsi' untuk memverifikasi hasil kembali ke teks asli."
        : "Dekripsi teks berhasil. Plaintext asli telah dikembalikan.",
      "success"
    );
  } catch (err) {
    showAlert(textAlert, "Gagal terhubung ke server Flask. Pastikan server sedang berjalan.");
  } finally {
    btnProcessText.disabled = false;
  }
});

// ==========================================
// TAB 2: FILE & MEDIA
// ==========================================
let fileMode = "encrypt";
let selectedFile = null;
let processedBlobUrl = null;
let processedFilename = "output.bin";
let inputPreviewUrl = null;

const fileInput = $("#file-input");
const fileKey = $("#file-key");
const fileAlert = $("#file-alert");
const dropzone = $("#dropzone");
const fileSelectedInfo = $("#file-selected-info");
const btnProcessFile = $("#btn-process-file");
const processFileLabel = $("#process-file-label");

const syncFileEye = bindPasswordToggle($("#toggle-file-key"), fileKey);

function updateFileModeUI() {
  const isEnc = fileMode === "encrypt";
  processFileLabel.textContent = isEnc ? "Proses Enkripsi File" : "Proses Dekripsi File";
}

$$("#file-mode-group .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    fileMode = btn.dataset.mode;
    $$("#file-mode-group .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
    updateFileModeUI();
    hideAlert(fileAlert);
  });
});

$("#gen-file-key").addEventListener("click", () => {
  fileKey.value = generateRandomKey(16);
  fileKey.type = "text";
  syncFileEye();
});

function handleSelectedFile(file) {
  selectedFile = file;
  hideAlert(fileAlert);

  if (inputPreviewUrl) {
    URL.revokeObjectURL(inputPreviewUrl);
    inputPreviewUrl = null;
  }

  if (!file) {
    fileSelectedInfo.classList.add("hidden");
    $("#input-image-preview-wrap").classList.add("hidden");
    return;
  }

  fileSelectedInfo.textContent = `${file.name} (${formatBytes(file.size)})`;
  fileSelectedInfo.classList.remove("hidden");

  if (file.name.toLowerCase().endsWith(".enc") && fileMode === "encrypt") {
    fileMode = "decrypt";
    $$("#file-mode-group .seg-btn").forEach((b) =>
      b.classList.toggle("active", b.dataset.mode === "decrypt")
    );
    updateFileModeUI();
  }

  if (file.type.startsWith("image/") || isImageFilename(file.name)) {
    inputPreviewUrl = URL.createObjectURL(file);
    $("#input-image-preview").src = inputPreviewUrl;
    $("#input-image-preview-wrap").classList.remove("hidden");
  } else {
    $("#input-image-preview-wrap").classList.add("hidden");
  }
}

dropzone.addEventListener("click", () => fileInput.click());
dropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    fileInput.click();
  }
});

dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("dragover");
});

dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));

dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
    handleSelectedFile(e.dataTransfer.files[0]);
  }
});

fileInput.addEventListener("change", () => {
  if (fileInput.files && fileInput.files.length > 0) {
    handleSelectedFile(fileInput.files[0]);
  }
});

$("#btn-clear-file").addEventListener("click", () => {
  fileInput.value = "";
  handleSelectedFile(null);
  $("#file-result-box").classList.add("hidden");
  $("#output-image-preview-wrap").classList.add("hidden");
  if (processedBlobUrl) {
    URL.revokeObjectURL(processedBlobUrl);
    processedBlobUrl = null;
  }
  hideAlert(fileAlert);
});

btnProcessFile.addEventListener("click", async () => {
  hideAlert(fileAlert);

  if (!selectedFile) {
    showAlert(fileAlert, "Silakan pilih file terlebih dahulu.");
    return;
  }
  if (!fileKey.value) {
    showAlert(fileAlert, "Kunci (key) tidak boleh kosong.");
    return;
  }

  const formData = new FormData();
  formData.append("mode", fileMode);
  formData.append("key", fileKey.value);
  formData.append("file", selectedFile);

  btnProcessFile.disabled = true;
  processFileLabel.textContent = "Memproses...";

  try {
    const res = await fetch("/api/file/process", {
      method: "POST",
      body: formData,
    });

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      showAlert(fileAlert, errData.error || "Gagal memproses file.");
      return;
    }

    const metaHeader = res.headers.get("X-Crypto-Meta");
    const meta = JSON.parse(atob(metaHeader));
    const blob = await res.blob();

    if (processedBlobUrl) URL.revokeObjectURL(processedBlobUrl);
    processedBlobUrl = URL.createObjectURL(blob);
    processedFilename = meta.output_filename;

    $("#file-result-title").textContent =
      meta.mode === "encrypt"
        ? "File Berhasil Dienkripsi"
        : "File Berhasil Didekripsi";
    $("#file-result-subtitle").textContent = `${meta.input_filename} → ${meta.output_filename}`;
    $("#m-file-size").textContent = `${formatBytes(meta.input_metrics.size_bytes)} → ${formatBytes(meta.output_metrics.size_bytes)}`;
    $("#m-file-time").textContent = `${meta.elapsed_ms} ms`;
    $("#m-file-entropy").textContent = `${meta.input_metrics.entropy} → ${meta.output_metrics.entropy} bit`;
    $("#m-file-hash-in").textContent = meta.input_metrics.sha256;
    $("#m-file-hash-out").textContent = meta.output_metrics.sha256;

    if (meta.mode === "decrypt" && isImageFilename(meta.output_filename)) {
      $("#output-image-preview").src = processedBlobUrl;
      $("#output-image-preview-wrap").classList.remove("hidden");
    } else {
      $("#output-image-preview-wrap").classList.add("hidden");
    }

    $("#file-steps-body").innerHTML = meta.steps
      .map(
        (s) => `
      <tr>
        <td>${s.index}</td>
        <td>${s.input_byte} (<code>0x${s.input_byte.toString(16).toUpperCase().padStart(2, "0")}</code>)</td>
        <td><code>${escapeHtml(s.key_char)}</code></td>
        <td>${s.key_byte}</td>
        <td><code>${escapeHtml(s.formula)}</code></td>
        <td><strong>${s.output_byte}</strong></td>
        <td><code>0x${s.output_hex}</code></td>
      </tr>`
      )
      .join("");

    $("#file-result-box").classList.remove("hidden");
  } catch (err) {
    showAlert(fileAlert, "Gagal memproses file. Pastikan server Flask masih berjalan.");
  } finally {
    btnProcessFile.disabled = false;
    updateFileModeUI();
  }
});

$("#btn-download-file").addEventListener("click", () => {
  if (!processedBlobUrl) return;
  const a = document.createElement("a");
  a.href = processedBlobUrl;
  a.download = processedFilename;
  document.body.appendChild(a);
  a.click();
  a.remove();
});
