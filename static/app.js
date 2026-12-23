// VigCrypt 256 — Frontend Logic
// Fitur: Teks, File, Steganografi LSB, Histogram Byte, Riwayat & Ekspor Laporan, Tema Gelap/Terang

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

// Menyimpan data histogram terakhir agar bisa digambar ulang saat ganti tema / resize
const lastHistograms = {
  textIn: null,
  textOut: null,
  fileIn: null,
  fileOut: null,
};

// ==========================================
// 1. TEMA GELAP / TERANG
// ==========================================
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

function redrawAllHistograms() {
  if (lastHistograms.textIn) drawHistogram($("#canvas-text-hist-in"), lastHistograms.textIn, "--hist-in");
  if (lastHistograms.textOut) drawHistogram($("#canvas-text-hist-out"), lastHistograms.textOut, "--hist-out");
  if (lastHistograms.fileIn) drawHistogram($("#canvas-file-hist-in"), lastHistograms.fileIn, "--hist-in");
  if (lastHistograms.fileOut) drawHistogram($("#canvas-file-hist-out"), lastHistograms.fileOut, "--hist-out");
}

btnThemeToggle.addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") || "light";
  const next = current === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("vigcrypt-theme", next);
  syncThemeUI();
  redrawAllHistograms();
});

syncThemeUI();
window.addEventListener("resize", redrawAllHistograms);

// ==========================================
// 2. HELPER UMUM & GRAFIK HISTOGRAM
// ==========================================
function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function generateRandomKey(length = 16, alphaOnly = false) {
  const chars = alphaOnly
    ? "ABCDEFGHJKLMNPQRSTUVWXYZ"
    : "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*";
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

function drawHistogram(canvas, bins, colorVar) {
  if (!canvas || !Array.isArray(bins) || bins.length === 0) return;

  const rect = canvas.getBoundingClientRect();
  const width = Math.max(rect.width, 260);
  const height = Math.max(rect.height, 130);
  const dpr = window.devicePixelRatio || 1;

  canvas.width = Math.floor(width * dpr);
  canvas.height = Math.floor(height * dpr);

  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, width, height);

  const styles = getComputedStyle(document.documentElement);
  const barColor = styles.getPropertyValue(colorVar).trim() || "#0284c7";
  const gridColor = styles.getPropertyValue("--hist-grid").trim() || "#e2e8f0";

  // Garis panduan horizontal tipis
  ctx.strokeStyle = gridColor;
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = Math.round((height / 4) * i) + 0.5;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  const maxVal = Math.max(...bins, 1);
  const gap = 2;
  const barWidth = Math.max((width - gap * (bins.length - 1)) / bins.length, 2);
  const padTop = 8;
  const usableH = height - padTop - 2;

  ctx.fillStyle = barColor;
  bins.forEach((val, idx) => {
    const h = val > 0 ? Math.max((val / maxVal) * usableH, 2) : 0;
    const x = idx * (barWidth + gap);
    const y = height - h;
    ctx.fillRect(x, y, barWidth, h);
  });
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
    if (target === "text" || target === "file") {
      requestAnimationFrame(redrawAllHistograms);
    }
  });
});

// ==========================================
// 3. RIWAYAT & EKSPOR LAPORAN
// ==========================================
const HISTORY_KEY = "vigcrypt-history-v1";
let testHistory = [];

function loadHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    testHistory = raw ? JSON.parse(raw) : [];
  } catch {
    testHistory = [];
  }
  renderHistory();
}

function addHistoryRecord(record) {
  const now = new Date();
  const entry = {
    timestamp: now.toLocaleString("id-ID", {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }),
    ...record,
  };
  testHistory.unshift(entry);
  if (testHistory.length > 100) testHistory.pop();
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(testHistory));
  } catch {
    // Abaikan jika storage penuh
  }
  renderHistory();
}

function renderHistory() {
  const badge = $("#history-count-badge");
  const emptyEl = $("#history-empty");
  const wrapEl = $("#history-table-wrap");
  const tbody = $("#history-body");
  const hasItems = testHistory.length > 0;

  badge.textContent = String(testHistory.length);
  badge.classList.toggle("hidden", !hasItems);
  emptyEl.classList.toggle("hidden", hasItems);
  wrapEl.classList.toggle("hidden", !hasItems);

  $("#btn-export-txt").disabled = !hasItems;
  $("#btn-export-csv").disabled = !hasItems;
  $("#btn-clear-history").disabled = !hasItems;

  if (!hasItems) {
    tbody.innerHTML = "";
    return;
  }

  tbody.innerHTML = testHistory
    .map(
      (h) => `
    <tr>
      <td>${escapeHtml(h.timestamp)}</td>
      <td>${escapeHtml(h.feature)}</td>
      <td><span class="badge">${escapeHtml(h.mode)}</span></td>
      <td>${escapeHtml(h.target)}</td>
      <td>${escapeHtml(h.size)}</td>
      <td>${escapeHtml(h.duration)}</td>
      <td>${escapeHtml(h.metric)}</td>
      <td><code>${escapeHtml((h.sha256 || "-").slice(0, 14))}...</code></td>
    </tr>`
    )
    .join("");
}

function downloadTextFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

$("#btn-export-txt").addEventListener("click", () => {
  const lines = [
    "================================================================",
    "LAPORAN HASIL PENGUJIAN APLIKASI KRIPTOGRAFI VIGCRYPT 256",
    "Algoritma : Extended Vigenere Cipher (256-Byte) & Steganografi LSB",
    `Tanggal   : ${new Date().toLocaleString("id-ID")}`,
    `Total Uji : ${testHistory.length} pengujian`,
    "================================================================",
    "",
  ];
  testHistory.forEach((h, idx) => {
    lines.push(`[Uji #${idx + 1}] ${h.timestamp}`);
    lines.push(`  Fitur   : ${h.feature} (${h.mode})`);
    lines.push(`  Objek   : ${h.target}`);
    lines.push(`  Ukuran  : ${h.size}`);
    lines.push(`  Durasi  : ${h.duration}`);
    lines.push(`  Metrik  : ${h.metric}`);
    lines.push(`  SHA-256 : ${h.sha256 || "-"}`);
    lines.push("");
  });
  downloadTextFile("laporan_pengujian_vigcrypt256.txt", lines.join("\n"), "text/plain;charset=utf-8");
});

$("#btn-export-csv").addEventListener("click", () => {
  const csvEscape = (v) => `"${String(v ?? "").replaceAll('"', '""')}"`;
  const header = ["Waktu", "Fitur", "Mode", "Objek", "Ukuran", "Durasi", "Metrik", "SHA256"].join(",");
  const rows = testHistory.map((h) =>
    [h.timestamp, h.feature, h.mode, h.target, h.size, h.duration, h.metric, h.sha256 || "-"]
      .map(csvEscape)
      .join(",")
  );
  downloadTextFile(
    "laporan_pengujian_vigcrypt256.csv",
    "\uFEFF" + [header, ...rows].join("\n"),
    "text/csv;charset=utf-8"
  );
});

$("#btn-clear-history").addEventListener("click", () => {
  testHistory = [];
  localStorage.removeItem(HISTORY_KEY);
  renderHistory();
});

loadHistory();

// ==========================================
// 4. TAB 1: TEKS (MOD 26 & MOD 256)
// ==========================================
let textMode = "encrypt";

const textInput = $("#text-input");
const textOutput = $("#text-output");
const textKey = $("#text-key");
const textKeyField = $("#text-key-field");
const hillMatrixField = $("#hill-matrix-field");
const textVariant = $("#text-variant");
const textFormat = $("#text-format");
const textFormatWrap = $("#text-format-wrap");
const textKeyHint = $("#text-key-hint");
const textAlert = $("#text-alert");
const btnEncryptText = $("#btn-encrypt-text");
const btnDecryptText = $("#btn-decrypt-text");
const btnCopyPlain = $("#btn-copy-plain");
const copyPlainLabel = $("#copy-plain-label");
const btnCopyText = $("#btn-copy-text");
const copyTextLabel = $("#copy-text-label");

const VARIANT_NAMES = {
  standard: "Vigenere Standar (Mod 26)",
  autokey: "Auto-Key Vigenere (Mod 26)",
  beaufort: "Beaufort Cipher (Mod 26)",
  playfair: "Playfair Cipher (5x5)",
  hill2x2: "Hill Cipher 2x2 (Mod 26)",
  extended256: "Extended Vigenere (Mod 256)",
};

const syncTextEye = bindPasswordToggle($("#toggle-text-key"), textKey);

function isMod26Variant() {
  return textVariant.value !== "extended256";
}

function isHillVariant() {
  return textVariant.value === "hill2x2";
}

function getHillMatrix() {
  return [
    [Number($("#hill-k00").value), Number($("#hill-k01").value)],
    [Number($("#hill-k10").value), Number($("#hill-k11").value)],
  ];
}

function setActiveTextMode(mode) {
  textMode = mode;
}

function syncTextCounters() {
  $("#text-input-count").textContent = `${textInput.value.length} karakter`;
  $("#text-output-count").textContent = `${textOutput.value.length} karakter`;
  btnCopyPlain.disabled = !textInput.value;
  btnCopyText.disabled = !textOutput.value;
}

$("#btn-hill-preset").addEventListener("click", () => {
  $("#hill-k00").value = 2;
  $("#hill-k01").value = 1;
  $("#hill-k10").value = 1;
  $("#hill-k11").value = 5;
});

function updateTextModeUI() {
  const mod26 = isMod26Variant();
  const hill = isHillVariant();

  textFormatWrap.classList.toggle("hidden", mod26);
  textKeyField.classList.toggle("hidden", hill);
  hillMatrixField.classList.toggle("hidden", !hill);

  if (hill) {
    $("#text-input-label").textContent = "Plaintext (Huruf A–Z)";
    $("#text-output-label").textContent = "Ciphertext (Huruf A–Z)";
    textInput.placeholder = "Ketik plaintext di sini untuk dienkripsi (contoh: SHOFIANURULHUSN)...";
    textOutput.placeholder = "Ketik ciphertext di sini untuk didekripsi (contoh: RBHNQIUJCNDUGGXY)...";
  } else if (textVariant.value === "playfair") {
    $("#text-input-label").textContent = "Plaintext (Huruf A–Z)";
    $("#text-output-label").textContent = "Ciphertext (Huruf A–Z)";
    textInput.placeholder = "Ketik plaintext huruf A–Z (contoh: GOODBROOMSSWEEPCLEAN)...";
    textOutput.placeholder = "Ketik ciphertext Playfair (contoh: FPTSCQTVTFDVEVDWGWEKSLUX)...";
    textKey.placeholder = "Masukkan frasa kunci (contoh: JALAN NAKULA SEBELAS)";
    textKeyHint.textContent =
      "Playfair 5×5: huruf J dibuang dari tabel kunci dan diganti I pada teks. Pasangan huruf kembar/ganjil disisipi Z.";
  } else if (mod26) {
    $("#text-input-label").textContent = "Plaintext (Huruf A–Z)";
    $("#text-output-label").textContent = "Ciphertext (Huruf A–Z)";
    textInput.placeholder = "Ketik plaintext di sini untuk dienkripsi (contoh: KRIPTOGRAFI)...";
    textOutput.placeholder = "Ketik ciphertext di sini untuk didekripsi (contoh: ULVRBYAECNS)...";
    textKey.placeholder = "Masukkan kunci huruf A–Z (contoh: KUNCI)";
    textKeyHint.textContent =
      "Mode Mod 26 menggunakan huruf A–Z (spasi diabaikan). Pilih Extended Mod 256 untuk angka dan simbol.";
  } else {
    $("#text-input-label").textContent = "Plaintext (Teks Asli)";
    $("#text-output-label").textContent = `Ciphertext (${textFormat.value.toUpperCase()})`;
    textInput.placeholder = "Ketik plaintext apa saja (huruf, angka, simbol, UTF-8)...";
    textOutput.placeholder = `Ketik atau tempelkan ciphertext (${textFormat.value.toUpperCase()}) untuk didekripsi...`;
    textKey.placeholder = "Masukkan kunci (contoh: KRIPTO2026)";
    textKeyHint.textContent = "Mode Mod 256 mendukung semua huruf, angka, spasi, dan simbol (UTF-8).";
  }
}

textVariant.addEventListener("change", () => {
  updateTextModeUI();
  hideAlert(textAlert);
});

textFormat.addEventListener("change", updateTextModeUI);

textInput.addEventListener("input", () => {
  setActiveTextMode("encrypt");
  syncTextCounters();
});

textOutput.addEventListener("input", () => {
  setActiveTextMode("decrypt");
  syncTextCounters();
});

$("#gen-text-key").addEventListener("click", () => {
  const mod26 = isMod26Variant();
  textKey.value = generateRandomKey(mod26 ? 8 : 14, mod26);
  textKey.type = "text";
  syncTextEye();
});

$("#btn-sample-text").addEventListener("click", () => {
  setActiveTextMode("encrypt");
  updateTextModeUI();

  const v = textVariant.value;
  if (v === "standard") {
    textKey.value = "KUNCI";
    textInput.value = "KRIPTOGRAFI";
  } else if (v === "autokey") {
    textKey.value = "INDO";
    textInput.value = "NEGARAPENGHASILMINYAK";
  } else if (v === "beaufort") {
    textKey.value = "FULLMOON";
    textInput.value = "MEET ME AT MIDNIGHT";
  } else if (v === "playfair") {
    textKey.value = "JALAN NAKULA SEBELAS";
    textInput.value = "GOODBROOMSSWEEPCLEAN";
  } else if (v === "hill2x2") {
    $("#hill-k00").value = 2;
    $("#hill-k01").value = 1;
    $("#hill-k10").value = 1;
    $("#hill-k11").value = 5;
    textInput.value = "SHOFIANURULHUSN";
  } else {
    textKey.value = "KRIPTO2026";
    textInput.value = "Halo! Uji coba Extended Vigenere Cipher 256-Byte (angka 123 & simbol @#).";
  }

  textOutput.value = "";
  textKey.type = "text";
  syncTextEye();
  syncTextCounters();
  hideAlert(textAlert);
});

$("#btn-clear-text").addEventListener("click", () => {
  textInput.value = "";
  textOutput.value = "";
  syncTextCounters();
  $("#text-result-extra").classList.add("hidden");
  $("#text-align-card").classList.add("hidden");
  $("#playfair-grid-wrap").classList.add("hidden");
  $("#text-align-pre").classList.remove("hidden");
  lastHistograms.textIn = null;
  lastHistograms.textOut = null;
  hideAlert(textAlert);
});

btnCopyPlain.addEventListener("click", async () => {
  if (!textInput.value) return;
  try {
    await navigator.clipboard.writeText(textInput.value);
    copyPlainLabel.textContent = "Tersalin";
    setTimeout(() => (copyPlainLabel.textContent = "Salin"), 1400);
  } catch {
    textInput.select();
    document.execCommand("copy");
  }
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

function spaceChars(str, maxLen = 40) {
  const sliced = str.length > maxLen ? str.slice(0, maxLen) : str;
  const suffix = str.length > maxLen ? " ..." : "";
  return sliced.split("").join(" ") + suffix;
}

async function runTextCrypto(mode) {
  hideAlert(textAlert);
  setActiveTextMode(mode);

  const isEnc = mode === "encrypt";
  const text = isEnc ? textInput.value : textOutput.value;
  const key = textKey.value;
  const variant = textVariant.value;
  const format = textFormat.value;
  const hill = variant === "hill2x2";

  if (!text) {
    showAlert(
      textAlert,
      isEnc
        ? "Kotak Plaintext (kiri) masih kosong. Ketik teks yang ingin dienkripsi."
        : "Kotak Ciphertext (kanan) masih kosong. Ketik atau tempelkan ciphertext yang ingin didekripsi."
    );
    return;
  }
  if (!hill && !key) {
    showAlert(textAlert, "Kunci (key) tidak boleh kosong.");
    return;
  }

  const bodyPayload = hill
    ? { mode, variant, text, matrix: getHillMatrix() }
    : { mode, variant, text, key, format };

  btnEncryptText.disabled = true;
  btnDecryptText.disabled = true;
  try {
    const res = await fetch("/api/text/process", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bodyPayload),
    });
    const data = await res.json();
    if (!res.ok) {
      showAlert(textAlert, data.error || "Terjadi kesalahan saat memproses teks.");
      return;
    }

    if (isEnc) {
      textOutput.value = data.output;
    } else {
      textInput.value = data.output;
    }
    syncTextCounters();

    const isAlpha = data.modulus === 26 || data.modulus === 25;

    $("#m-text-size").textContent = isAlpha ? `${data.total_bytes} huruf` : `${data.total_bytes} byte`;
    $("#m-text-time").textContent = `${data.elapsed_ms} ms`;
    $("#m-text-entropy").textContent = `${data.input_metrics.entropy} → ${data.output_metrics.entropy} bit`;
    $("#m-text-hash").textContent = data.output_metrics.sha256;

    $("#text-hist-in-label").textContent = `Entropi: ${data.input_metrics.entropy} bit`;
    $("#text-hist-out-label").textContent = `Entropi: ${data.output_metrics.entropy} bit`;

    const axisHtml = isAlpha
      ? "<span>A</span><span>G</span><span>M</span><span>S</span><span>Z</span>"
      : "<span>0</span><span>64</span><span>128</span><span>192</span><span>255</span>";
    $("#text-hist-axis-in").innerHTML = axisHtml;
    $("#text-hist-axis-out").innerHTML = axisHtml;
    $("#text-hist-heading").textContent = isAlpha
      ? "Histogram Distribusi Huruf (A–Z)"
      : "Histogram Distribusi Byte (0–255)";

    if (variant === "playfair") {
      $("#text-align-title").textContent = "Bujursangkar Kunci 5×5 & Pasangan Bigram (Playfair)";
      $("#text-align-badge").textContent = `Kunci unik: ${data.key_prefix}`;
      $("#text-align-pre").classList.add("hidden");
      $("#playfair-grid-wrap").classList.remove("hidden");

      const flatCells = data.matrix_5x5.flat();
      $("#playfair-grid").innerHTML = flatCells
        .map(
          (ch, idx) =>
            `<div class="pf-cell${idx < data.key_unique_len ? " key-cell" : ""}">${escapeHtml(ch)}</div>`
        )
        .join("");

      const inLabel = isEnc ? "Plainteks " : "Cipherteks";
      const outLabel = isEnc ? "Cipherteks" : "Plainteks ";
      $("#playfair-digram-pre").textContent =
        `${inLabel} : ${data.digrams_in.join(" ")}\n` +
        `${outLabel} : ${data.digrams_out.join(" ")}`;
      $("#playfair-note").textContent = data.padded
        ? "Sel biru = huruf unik kata kunci (tanpa J). Huruf Z disisipkan pada pasangan huruf kembar atau untuk menggenapkan jumlah huruf."
        : "Sel biru = huruf unik kata kunci (tanpa J), sisanya melengkapi 25 huruf alfabet.";
      $("#text-align-card").classList.remove("hidden");

      $("#text-steps-heading").textContent = "Visualisasi Perhitungan Per Pasangan Bigram (Playfair 5×5)";
      $("#text-steps-note").textContent = `Menampilkan ${data.steps.length} pasangan bigram`;

      $("#text-steps-head").innerHTML = `
        <tr>
          <th>No</th>
          <th>Bigram Input</th>
          <th>Posisi (Baris, Kolom)</th>
          <th>Aturan Playfair</th>
          <th>Posisi Hasil</th>
          <th>Bigram Hasil</th>
        </tr>`;

      $("#text-steps-body").innerHTML = data.steps
        .map(
          (s) => `
        <tr>
          <td>${s.pair_no}</td>
          <td><code>${escapeHtml(s.pair_in)}</code></td>
          <td><code>${escapeHtml(s.pos_in)}</code></td>
          <td>${escapeHtml(s.rule)}</td>
          <td><code>${escapeHtml(s.pos_out)}</code></td>
          <td><strong><code>${escapeHtml(s.pair_out)}</code></strong></td>
        </tr>`
        )
        .join("");
    } else if (variant === "hill2x2") {
      $("#playfair-grid-wrap").classList.add("hidden");
      $("#text-align-pre").classList.remove("hidden");
      const m = data.matrix;
      const inv = data.inv_matrix;
      $("#text-align-title").textContent = "Detail Matriks Kunci & Invers (Hill Cipher 2×2)";
      $("#text-align-badge").textContent = `det(K) = ${data.det} · det⁻¹ mod 26 = ${data.det_inv}`;
      const padLine = data.padded
        ? `\nPadding         : Panjang ganjil (${data.original_length} huruf) -> ditambah 'X' menjadi ${data.cleaned_input}`
        : "";
      $("#text-align-pre").textContent =
        `Matriks Kunci K : [[${m[0][0]}, ${m[0][1]}], [${m[1][0]}, ${m[1][1]}]]\n` +
        `Determinan      : det(K) = ${data.det} (mod 26 = ${data.det_mod}), invers mod 26 = ${data.det_inv}\n` +
        `Invers K^-1     : [[${inv[0][0]}, ${inv[0][1]}], [${inv[1][0]}, ${inv[1][1]}]]` +
        padLine;
      $("#text-align-card").classList.remove("hidden");

      $("#text-steps-heading").textContent = "Visualisasi Perhitungan Per Pasangan Huruf (Hill 2×2)";
      $("#text-steps-note").textContent = `Menampilkan ${data.steps.length} pasangan digram`;

      $("#text-steps-head").innerHTML = `
        <tr>
          <th>No</th>
          <th>Pasangan Input</th>
          <th>Vektor Input</th>
          <th>Perhitungan Perkalian Matriks (Mod 26)</th>
          <th>Vektor Hasil</th>
          <th>Pasangan Hasil</th>
        </tr>`;

      $("#text-steps-body").innerHTML = data.steps
        .map(
          (s) => `
        <tr>
          <td>${s.pair_no}</td>
          <td><code>${escapeHtml(s.pair_in)}</code></td>
          <td>${escapeHtml(s.vec_in)}</td>
          <td><code>${escapeHtml(s.formula)}</code></td>
          <td>${escapeHtml(s.vec_out)}</td>
          <td><strong><code>${escapeHtml(s.pair_out)}</code></strong></td>
        </tr>`
        )
        .join("");
    } else if (isAlpha) {
      $("#playfair-grid-wrap").classList.add("hidden");
      $("#text-align-pre").classList.remove("hidden");
      const inLabel = isEnc ? "Plainteks " : "Cipherteks";
      const outLabel = isEnc ? "Cipherteks" : "Plainteks ";
      $("#text-align-title").textContent = "Penyelarasan Huruf & Kunci (Mod 26)";
      $("#text-align-badge").textContent = VARIANT_NAMES[variant] || "Mod 26";
      $("#text-align-pre").textContent =
        `${inLabel} : ${spaceChars(data.cleaned_input)}\n` +
        `Kunci      : ${spaceChars(data.effective_key)}\n` +
        `${outLabel} : ${spaceChars(data.output)}`;
      $("#text-align-card").classList.remove("hidden");

      $("#text-steps-heading").textContent = "Visualisasi Perhitungan Per Huruf (Mod 26)";
      $("#text-steps-note").textContent =
        data.total_bytes > data.steps.length
          ? `Menampilkan ${data.steps.length} dari ${data.total_bytes} huruf`
          : `Menampilkan seluruh ${data.steps.length} huruf`;

      $("#text-steps-head").innerHTML = `
        <tr>
          <th>i</th>
          <th>Huruf Input</th>
          <th>Nilai (0–25)</th>
          <th>Huruf Kunci</th>
          <th>Nilai Kunci</th>
          <th>Rumus Modulo 26</th>
          <th>Nilai Hasil</th>
          <th>Huruf Hasil</th>
        </tr>`;

      $("#text-steps-body").innerHTML = data.steps
        .map(
          (s) => `
        <tr>
          <td>${s.index}</td>
          <td><code>${escapeHtml(s.input_char)}</code></td>
          <td>${s.input_val}</td>
          <td><code>${escapeHtml(s.key_char)}</code></td>
          <td>${s.key_val}</td>
          <td><code>${escapeHtml(s.formula)}</code></td>
          <td>${s.output_val}</td>
          <td><strong><code>${escapeHtml(s.output_char)}</code></strong></td>
        </tr>`
        )
        .join("");
    } else {
      $("#text-align-card").classList.add("hidden");
      $("#text-steps-heading").textContent = "Visualisasi Perhitungan Per Byte (Mod 256)";
      $("#text-steps-note").textContent =
        data.total_bytes > data.steps.length
          ? `Menampilkan ${data.steps.length} dari ${data.total_bytes} byte`
          : `Menampilkan seluruh ${data.steps.length} byte`;

      $("#text-steps-head").innerHTML = `
        <tr>
          <th>i</th>
          <th>Input (Char)</th>
          <th>Byte Input</th>
          <th>Key (Char)</th>
          <th>Byte Key</th>
          <th>Rumus Modulo 256</th>
          <th>Byte Hasil</th>
          <th>Hex</th>
        </tr>`;

      $("#text-steps-body").innerHTML = data.steps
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
    }

    $("#text-result-extra").classList.remove("hidden");

    lastHistograms.textIn = data.input_histogram;
    lastHistograms.textOut = data.output_histogram;
    requestAnimationFrame(() => {
      drawHistogram($("#canvas-text-hist-in"), data.input_histogram, "--hist-in");
      drawHistogram($("#canvas-text-hist-out"), data.output_histogram, "--hist-out");
    });

    const preview = text.length > 26 ? text.slice(0, 26) + "..." : text;
    const modeLabel = isAlpha
      ? `${isEnc ? "Enkripsi" : "Dekripsi"} (${VARIANT_NAMES[variant]})`
      : `${isEnc ? "Enkripsi" : "Dekripsi"} (Mod 256 · ${format.toUpperCase()})`;

    addHistoryRecord({
      feature: "Teks",
      mode: modeLabel,
      target: preview,
      size: isAlpha ? `${data.total_bytes} huruf` : `${data.total_bytes} B`,
      duration: `${data.elapsed_ms} ms`,
      metric: `Entropi ${data.input_metrics.entropy} -> ${data.output_metrics.entropy}`,
      sha256: data.output_metrics.sha256,
    });

    showAlert(
      textAlert,
      isEnc
        ? "Enkripsi berhasil. Hasil muncul di kotak Ciphertext (kanan) — kamu bisa langsung klik 'Dekripsi' untuk menguji balik."
        : "Dekripsi berhasil. Plaintext asli ditampilkan di kotak Plaintext (kiri).",
      "success"
    );
  } catch (err) {
    showAlert(textAlert, "Gagal terhubung ke server Flask. Pastikan server sedang berjalan.");
  } finally {
    btnEncryptText.disabled = false;
    btnDecryptText.disabled = false;
  }
}

btnEncryptText.addEventListener("click", () => runTextCrypto("encrypt"));
btnDecryptText.addEventListener("click", () => runTextCrypto("decrypt"));

updateTextModeUI();
syncTextCounters();

// ==========================================
// 5. TAB 2: FILE & MEDIA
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
  lastHistograms.fileIn = null;
  lastHistograms.fileOut = null;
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
      meta.mode === "encrypt" ? "File Berhasil Dienkripsi" : "File Berhasil Didekripsi";
    $("#file-result-subtitle").textContent = `${meta.input_filename} → ${meta.output_filename}`;
    $("#m-file-size").textContent = `${formatBytes(meta.input_metrics.size_bytes)} → ${formatBytes(meta.output_metrics.size_bytes)}`;
    $("#m-file-time").textContent = `${meta.elapsed_ms} ms`;
    $("#m-file-entropy").textContent = `${meta.input_metrics.entropy} → ${meta.output_metrics.entropy} bit`;
    $("#m-file-hash-in").textContent = meta.input_metrics.sha256;
    $("#m-file-hash-out").textContent = meta.output_metrics.sha256;

    $("#file-hist-in-label").textContent = `Entropi: ${meta.input_metrics.entropy} bit`;
    $("#file-hist-out-label").textContent = `Entropi: ${meta.output_metrics.entropy} bit`;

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

    lastHistograms.fileIn = meta.input_histogram;
    lastHistograms.fileOut = meta.output_histogram;
    requestAnimationFrame(() => {
      drawHistogram($("#canvas-file-hist-in"), meta.input_histogram, "--hist-in");
      drawHistogram($("#canvas-file-hist-out"), meta.output_histogram, "--hist-out");
    });

    addHistoryRecord({
      feature: "File",
      mode: meta.mode === "encrypt" ? "Enkripsi" : "Dekripsi",
      target: meta.output_filename,
      size: formatBytes(meta.output_metrics.size_bytes),
      duration: `${meta.elapsed_ms} ms`,
      metric: `Entropi ${meta.input_metrics.entropy} -> ${meta.output_metrics.entropy}`,
      sha256: meta.output_metrics.sha256,
    });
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

// ==========================================
// 6. TAB 3: STEGANOGRAFI LSB
// ==========================================
let stegoMode = "embed";
let stegoSelectedFile = null;
let stegoOrigPreviewUrl = null;
let stegoOutputBlob = null;
let stegoOutputUrl = null;
let stegoOutputFilename = "stego_gambar.png";

const stegoFileInput = $("#stego-file-input");
const stegoDropzone = $("#stego-dropzone");
const stegoFileChip = $("#stego-file-chip");
const stegoKey = $("#stego-key");
const stegoMessage = $("#stego-message");
const stegoMessageField = $("#stego-message-field");
const stegoAlert = $("#stego-alert");
const btnProcessStego = $("#btn-process-stego");
const processStegoLabel = $("#process-stego-label");

const syncStegoEye = bindPasswordToggle($("#toggle-stego-key"), stegoKey);

function updateStegoModeUI() {
  const isEmbed = stegoMode === "embed";
  stegoMessageField.classList.toggle("hidden", !isEmbed);
  $("#stego-drop-title").textContent = isEmbed
    ? "Pilih gambar cover (PNG, JPG, BMP, WebP)"
    : "Pilih gambar PNG hasil steganografi";
  $("#stego-drop-sub").textContent = isEmbed
    ? "Hasil steganografi selalu disimpan sebagai PNG (lossless) agar bit rahasia tetap utuh"
    : "Pastikan file berupa PNG asli hasil penyisipan yang belum dikompres ulang";
  processStegoLabel.textContent = isEmbed ? "Sisipkan ke Gambar" : "Ekstrak Pesan";
  stegoFileInput.accept = isEmbed ? "image/png,image/jpeg,image/bmp,image/webp" : "image/png";
}

$$("#stego-mode-group .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    stegoMode = btn.dataset.mode;
    $$("#stego-mode-group .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
    updateStegoModeUI();
    hideAlert(stegoAlert);
  });
});

$("#gen-stego-key").addEventListener("click", () => {
  stegoKey.value = generateRandomKey(14);
  stegoKey.type = "text";
  syncStegoEye();
});

stegoMessage.addEventListener("input", () => {
  const bytesLen = new TextEncoder().encode(stegoMessage.value).length;
  $("#stego-msg-count").textContent = `${stegoMessage.value.length} karakter (${bytesLen} byte)`;
});

function handleStegoFile(file) {
  stegoSelectedFile = file;
  hideAlert(stegoAlert);

  if (stegoOrigPreviewUrl) {
    URL.revokeObjectURL(stegoOrigPreviewUrl);
    stegoOrigPreviewUrl = null;
  }

  if (!file) {
    stegoFileChip.classList.add("hidden");
    return;
  }

  stegoFileChip.textContent = `${file.name} (${formatBytes(file.size)})`;
  stegoFileChip.classList.remove("hidden");
  stegoOrigPreviewUrl = URL.createObjectURL(file);
}

stegoDropzone.addEventListener("click", () => stegoFileInput.click());
stegoDropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    stegoFileInput.click();
  }
});
stegoDropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  stegoDropzone.classList.add("dragover");
});
stegoDropzone.addEventListener("dragleave", () => stegoDropzone.classList.remove("dragover"));
stegoDropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  stegoDropzone.classList.remove("dragover");
  if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
    handleStegoFile(e.dataTransfer.files[0]);
  }
});
stegoFileInput.addEventListener("change", () => {
  if (stegoFileInput.files && stegoFileInput.files.length > 0) {
    handleStegoFile(stegoFileInput.files[0]);
  }
});

$("#btn-clear-stego").addEventListener("click", () => {
  stegoFileInput.value = "";
  stegoMessage.value = "";
  $("#stego-msg-count").textContent = "0 karakter";
  handleStegoFile(null);
  $("#stego-embed-result").classList.add("hidden");
  $("#stego-extract-result").classList.add("hidden");
  if (stegoOutputUrl) {
    URL.revokeObjectURL(stegoOutputUrl);
    stegoOutputUrl = null;
    stegoOutputBlob = null;
  }
  hideAlert(stegoAlert);
});

btnProcessStego.addEventListener("click", async () => {
  hideAlert(stegoAlert);

  if (!stegoSelectedFile) {
    showAlert(stegoAlert, "Silakan pilih gambar terlebih dahulu.");
    return;
  }
  if (!stegoKey.value) {
    showAlert(stegoAlert, "Kunci (key) tidak boleh kosong.");
    return;
  }
  if (stegoMode === "embed" && !stegoMessage.value) {
    showAlert(stegoAlert, "Pesan rahasia tidak boleh kosong.");
    return;
  }

  btnProcessStego.disabled = true;
  processStegoLabel.textContent = "Memproses...";

  try {
    if (stegoMode === "embed") {
      const formData = new FormData();
      formData.append("image", stegoSelectedFile);
      formData.append("message", stegoMessage.value);
      formData.append("key", stegoKey.value);

      const res = await fetch("/api/stego/embed", { method: "POST", body: formData });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        showAlert(stegoAlert, err.error || "Gagal menyisipkan pesan.");
        return;
      }

      const meta = JSON.parse(atob(res.headers.get("X-Stego-Meta")));
      const blob = await res.blob();

      if (stegoOutputUrl) URL.revokeObjectURL(stegoOutputUrl);
      stegoOutputBlob = blob;
      stegoOutputUrl = URL.createObjectURL(blob);
      stegoOutputFilename = meta.output_filename;

      $("#stego-embed-subtitle").textContent = `${meta.input_filename} → ${meta.output_filename} (${formatBytes(meta.output_size)})`;
      $("#m-stego-dim").textContent = `${meta.width} × ${meta.height} px`;
      $("#m-stego-cap").textContent = `${meta.message_bytes} / ${meta.capacity_bytes} B (${meta.usage_percent}%)`;
      $("#m-stego-psnr").textContent = `${meta.psnr_db} dB`;
      $("#m-stego-time").textContent = `${meta.elapsed_ms} ms`;

      $("#stego-orig-preview").src = stegoOrigPreviewUrl;
      $("#stego-out-preview").src = stegoOutputUrl;

      $("#stego-extract-result").classList.add("hidden");
      $("#stego-embed-result").classList.remove("hidden");

      addHistoryRecord({
        feature: "Steganografi",
        mode: "Sisipkan (LSB)",
        target: meta.output_filename,
        size: formatBytes(meta.output_size),
        duration: `${meta.elapsed_ms} ms`,
        metric: `PSNR ${meta.psnr_db} dB (${meta.message_bytes} B pesan)`,
        sha256: meta.output_sha256,
      });
    } else {
      const formData = new FormData();
      formData.append("image", stegoSelectedFile);
      formData.append("key", stegoKey.value);

      const res = await fetch("/api/stego/extract", { method: "POST", body: formData });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showAlert(stegoAlert, data.error || "Gagal mengekstrak pesan.");
        return;
      }

      $("#stego-extract-subtitle").textContent = `Sumber: ${data.filename}`;
      $("#stego-extracted-text").value = data.message;
      $("#m-ext-size").textContent = `${data.message_bytes} byte`;
      $("#m-ext-dim").textContent = `${data.width} × ${data.height} px`;
      $("#m-ext-time").textContent = `${data.elapsed_ms} ms`;
      $("#m-ext-hex").textContent = data.cipher_hex_preview;

      $("#stego-embed-result").classList.add("hidden");
      $("#stego-extract-result").classList.remove("hidden");

      addHistoryRecord({
        feature: "Steganografi",
        mode: "Ekstrak (LSB)",
        target: data.filename,
        size: `${data.message_bytes} B pesan`,
        duration: `${data.elapsed_ms} ms`,
        metric: `${data.width}x${data.height} px`,
        sha256: data.image_sha256,
      });
    }
  } catch (err) {
    showAlert(stegoAlert, "Gagal memproses steganografi. Pastikan server Flask berjalan.");
  } finally {
    btnProcessStego.disabled = false;
    updateStegoModeUI();
  }
});

$("#btn-download-stego").addEventListener("click", () => {
  if (!stegoOutputUrl) return;
  const a = document.createElement("a");
  a.href = stegoOutputUrl;
  a.download = stegoOutputFilename;
  document.body.appendChild(a);
  a.click();
  a.remove();
});

$("#btn-test-stego-extract").addEventListener("click", () => {
  if (!stegoOutputBlob) return;
  const file = new File([stegoOutputBlob], stegoOutputFilename, { type: "image/png" });
  stegoMode = "extract";
  $$("#stego-mode-group .seg-btn").forEach((b) =>
    b.classList.toggle("active", b.dataset.mode === "extract")
  );
  updateStegoModeUI();
  handleStegoFile(file);
  $("#stego-embed-result").classList.add("hidden");
  showAlert(
    stegoAlert,
    "Gambar stego sudah dimuat ke mode Ekstrak. Klik 'Ekstrak Pesan' untuk membuktikan pesannya tersimpan di dalam gambar.",
    "success"
  );
});

$("#btn-copy-stego-msg").addEventListener("click", async () => {
  const txt = $("#stego-extracted-text").value;
  if (!txt) return;
  try {
    await navigator.clipboard.writeText(txt);
    $("#copy-stego-label").textContent = "Tersalin";
    setTimeout(() => ($("#copy-stego-label").textContent = "Salin Pesan"), 1400);
  } catch {
    $("#stego-extracted-text").select();
    document.execCommand("copy");
  }
});
