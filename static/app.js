const $ = (id) => document.getElementById(id);

const root = $("app-root");
const MAX_MB = Number(root.dataset.maxMb || 50);
const MIN_PW = Number(root.dataset.minPw || 8);

const form = $("tool-form");
const msg = $("message");
const submitBtn = $("submit-btn");
const submitText = $("submit-text");
const btnSpinner = $("btn-spinner");
const dropzone = $("dropzone");
const fileInput = $("file");

let mode = "encrypt";
let selectedFile = null;
let inspectedInfo = null;
let historyRows = [];
let historyFilter = "all";
let inspectSeq = 0;

const GROUPS = {
  encrypt: ["g-pass", "g-confirm", "g-options"],
  decrypt: ["g-cred", "g-pass", "g-rec"],
  reset: ["g-cred", "g-pass", "g-rec", "g-new", "g-confirm"],
  inspect: [],
};

const MODE_META = {
  encrypt: {
    fileLabel: "File to encrypt",
    btnLabel: "Encrypt and download",
    success: "File encrypted. Your download has started.",
    subtitle: "Wrap any file with a random 256-bit data key and optional one-time recovery key.",
    chip: "Encrypt",
    bpSummary: "Your file is sealed with a fresh 256-bit data key (DEK), wrapped twice inside the v2 binary header.",
  },
  decrypt: {
    fileLabel: "Encrypted file (.enc)",
    btnLabel: "Decrypt and download",
    success: "File decrypted. Your download has started.",
    subtitle: "Unlock the data key using your password or recovery key to restore the original file.",
    chip: "Decrypt",
    bpSummary: "Verifies the authenticated header and unlocks the 256-bit DEK using your chosen credential slot.",
  },
  reset: {
    fileLabel: "Encrypted file (.enc)",
    btnLabel: "Set new password and download",
    success: "Password updated. Download your updated .enc file.",
    subtitle: "Re-wrap the data key with a new password without re-encrypting the file payload.",
    chip: "Re-wrap",
    bpSummary: "Unlocks the existing DEK and writes a fresh salt and password slot while leaving ciphertext untouched.",
  },
  inspect: {
    fileLabel: "Encrypted file (.enc)",
    btnLabel: "Show file details",
    success: "",
    subtitle: "Read the authenticated v2 envelope header to verify cipher, KDF, and recovery slot status.",
    chip: "Inspect",
    bpSummary: "Reads only the unencrypted metadata prefix and slot layout; no password or key is needed.",
  },
};

const ALG_INFO = {
  "aes-256-gcm": {
    short: "Authenticated encryption · Hardware-accelerated (Recommended)",
    detail: "256-bit AES in Galois/Counter Mode (AEAD). Combines confidentiality and integrity verification in one pass; fastest on modern CPUs with AES-NI.",
    ivBytes: "12 B",
  },
  "chacha20-poly1305": {
    short: "Modern stream AEAD · Great on mobile & ARM",
    detail: "256-bit ChaCha20 stream cipher paired with Poly1305 MAC. Constant-time in software and fast even without AES hardware instructions.",
    ivBytes: "12 B",
  },
  "aes-256-cbc-hmac-sha256": {
    short: "Classic AES-CBC + Encrypt-then-MAC (SHA-256)",
    detail: "256-bit AES-CBC with PKCS#7 padding authenticated via HMAC-SHA256. The MAC is verified before decryption to prevent padding oracle attacks.",
    ivBytes: "16 B",
  },
};

const KDF_INFO = {
  "pbkdf2-sha256": {
    short: "600,000 iterations · NIST standard & fast",
    detail: "Derives a 256-bit key-encryption key using 600,000 rounds of PBKDF2-HMAC-SHA256 with a unique 16-byte random salt per file.",
  },
  scrypt: {
    short: "Memory-hard (N=2¹⁵) · Stronger against GPU cracking",
    detail: "Memory-hard key derivation (N=32768, r=8, p=1) requiring significant RAM per guess, raising the cost of custom ASIC or GPU attacks.",
  },
};

const SEGMENT_INFO = {
  prefix: ["Prefix (12 bytes)", "Authenticated header storing magic bytes (FENC), format version, cipher ID, KDF ID, flags, and work factor."],
  salt: ["Random Salt (16 bytes)", "Cryptographically random per-file salt mixed into PBKDF2 or scrypt so identical passwords produce unique keys."],
  pwslot: ["Password Slot (60 bytes)", "12-byte nonce + AES-256-GCM wrapped 256-bit data encryption key (DEK), bound to the authenticated prefix and salt."],
  rkslot: ["Recovery Slot (60 bytes, optional)", "Second wrapped copy of the DEK encrypted with a random 256-bit recovery key shown once at creation."],
  iv: ["Initialization Vector (12 or 16 bytes)", "Fresh random nonce/IV unique to this encryption, authenticated together with the ciphertext."],
  body: ["Ciphertext + Auth Tag (Variable)", "Encrypted payload plus 16-byte AEAD tag (or 32-byte HMAC-SHA256). Any tampered byte causes decryption to fail."],
};

// Theme management
function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  localStorage.setItem("keyfold-theme", theme);
}

(function initTheme() {
  const saved = localStorage.getItem("keyfold-theme");
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  applyTheme(saved || (prefersDark ? "dark" : "light"));
})();

$("theme-toggle").addEventListener("click", () => {
  const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
  applyTheme(next);
  toast(`Switched to ${next} theme`);
});

// Toast helper
function toast(text) {
  const container = $("toast-container");
  const item = document.createElement("div");
  item.className = "toast-item";
  item.textContent = text;
  container.appendChild(item);
  setTimeout(() => item.remove(), 2600);
}

// Helpers
const useRecovery = () => document.querySelector("input[name=cred]:checked").value === "recovery";

const formatSize = (n) => {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(2)} MB`;
};

function formatRelativeTime(iso) {
  const date = new Date(iso);
  const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (diffSec < 45) return "Just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 604800) return `${Math.floor(diffSec / 86400)}d ago`;
  return date.toLocaleDateString();
}

function say(text, kind) {
  msg.textContent = text;
  msg.className = `alert-banner alert-${kind}`;
}

function clearFeedback() {
  msg.className = "alert-banner d-none";
  $("details-wrap").classList.add("d-none");
}

function saveBlob(blob, name) {
  const a = Object.assign(document.createElement("a"), {
    href: URL.createObjectURL(blob),
    download: name,
  });
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(a.href);
}

// Password strength & matching
function evaluateStrength(pw) {
  if (!pw) return { score: 0, label: `Minimum ${MIN_PW} characters`, len: false, caseMix: false, numSym: false };
  const len = pw.length >= MIN_PW;
  const caseMix = /[a-z]/.test(pw) && /[A-Z]/.test(pw);
  const numSym = /[0-9]/.test(pw) || /[^A-Za-z0-9]/.test(pw);

  if (!len) return { score: 1, label: `Too short (${pw.length}/${MIN_PW})`, len, caseMix, numSym };

  let pts = 1;
  if (pw.length >= 12) pts += 1;
  if (caseMix) pts += 1;
  if (numSym) pts += 1;
  if (pw.length >= 16 && (caseMix || numSym)) pts = Math.max(pts, 4);

  const score = Math.min(4, Math.max(1, pts));
  const labels = ["", "Weak", "Fair", "Strong", "Very strong"];
  return { score, label: labels[score], len, caseMix, numSym };
}

function updateStrengthUI(pw, wrapId, labelId, checksId) {
  const wrap = $(wrapId);
  const label = $(labelId);
  const checks = $(checksId);
  if (!wrap || !label || !checks) return;

  const res = evaluateStrength(pw);
  wrap.dataset.score = String(res.score);
  label.textContent = res.label;
  checks.querySelector('[data-check="len"]').classList.toggle("met", res.len);
  checks.querySelector('[data-check="case"]').classList.toggle("met", res.caseMix);
  checks.querySelector('[data-check="num"]').classList.toggle("met", res.numSym);
}

function updateConfirmMatch() {
  const badge = $("confirm-match");
  const primary = mode === "reset" ? $("new_password").value : $("password").value;
  const confirm = $("confirm").value;
  if (!confirm || (mode !== "encrypt" && mode !== "reset")) {
    badge.className = "match-pill d-none";
    return;
  }
  const matches = primary === confirm;
  badge.textContent = matches ? "Passwords match" : "Doesn't match";
  badge.className = `match-pill ${matches ? "is-match" : "is-mismatch"}`;
}

function generateStrongPassword() {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#$%&*-_+?";
  const all = upper + lower + digits + symbols;

  const rand = (max) => {
    const arr = new Uint32Array(1);
    window.crypto.getRandomValues(arr);
    return arr[0] % max;
  };

  const chars = [
    upper[rand(upper.length)],
    lower[rand(lower.length)],
    digits[rand(digits.length)],
    symbols[rand(symbols.length)],
  ];
  for (let i = chars.length; i < 18; i++) chars.push(all[rand(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = rand(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

// Blueprint & sidebar synchronization
function updateSidebar() {
  const alg = $("algorithm").value;
  const kdf = $("kdf").value;
  const hasRk = mode === "encrypt"
    ? $("recovery").checked
    : inspectedInfo
      ? inspectedInfo.has_recovery_key
      : true;

  const meta = MODE_META[mode];
  $("bp-mode-chip").textContent = meta.chip;
  $("bp-summary").textContent = meta.bpSummary;

  const activeAlg = inspectedInfo && mode !== "encrypt" ? inspectedInfo.algorithm : alg;
  const activeKdf = inspectedInfo && mode !== "encrypt" ? inspectedInfo.key_derivation : kdf;

  $("cfg-alg").textContent = activeAlg;
  $("cfg-kdf").textContent = activeKdf;
  $("cfg-rk").textContent = hasRk
    ? (mode === "encrypt" ? "Enabled (one-time key)" : "Present in header")
    : "Disabled / absent";

  const algMeta = ALG_INFO[activeAlg] || ALG_INFO["aes-256-gcm"];
  const kdfMeta = KDF_INFO[activeKdf] || KDF_INFO["pbkdf2-sha256"];

  $("alg-desc").textContent = (ALG_INFO[alg] || algMeta).short;
  $("kdf-desc").textContent = (KDF_INFO[kdf] || kdfMeta).short;
  $("spec-alg-name").textContent = activeAlg;
  $("spec-alg-text").textContent = algMeta.detail;
  $("spec-kdf-name").textContent = activeKdf;
  $("spec-kdf-text").textContent = kdfMeta.detail;

  $("env-iv-size").textContent = algMeta.ivBytes;
  $("env-seg-rk").classList.toggle("env-dim", !hasRk);
}

// Render form & visibility per mode
function render() {
  const show = new Set(GROUPS[mode]);
  if (mode === "decrypt" || mode === "reset") {
    show.delete(useRecovery() ? "g-pass" : "g-rec");
  }
  document.querySelectorAll(".grp").forEach((g) => g.classList.toggle("d-none", !show.has(g.id)));

  const meta = MODE_META[mode];
  $("file-label").textContent = meta.fileLabel;
  submitText.textContent = meta.btnLabel;
  $("mode-subtitle").textContent = meta.subtitle;

  $("pass-label").textContent = mode === "reset" ? "Current password" : "Password";
  $("confirm-label").textContent = mode === "reset" ? "Repeat new password" : "Repeat password";
  $("gen-pw").classList.toggle("d-none", mode !== "encrypt");
  $("pw-strength-wrap").classList.toggle("d-none", mode !== "encrypt");
  $("pass-help").classList.toggle("d-none", mode !== "encrypt");
  $("lost-note").classList.toggle("d-none", mode !== "decrypt");
  $("password").placeholder = mode === "encrypt"
    ? `Enter at least ${MIN_PW} characters`
    : "Enter your password";

  // Recovery radio availability if inspected
  const rkOption = $("cred-rk-wrap");
  const rkRadio = $("cred-rk");
  const rkMissing = inspectedInfo && !inspectedInfo.has_recovery_key && (mode === "decrypt" || mode === "reset");
  rkOption.classList.toggle("is-disabled", Boolean(rkMissing));
  rkRadio.disabled = Boolean(rkMissing);
  if (rkMissing && rkRadio.checked) {
    $("cred-pw").checked = true;
    render();
    return;
  }

  document.querySelectorAll(".mode-btn").forEach((b) => {
    const active = b.dataset.mode === mode;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  });

  updateConfirmMatch();
  updateSidebar();
  renderSmartBanner();
}

function resetPasswordVisibility() {
  document.querySelectorAll(".pw-toggle").forEach((btn) => {
    const input = $(btn.dataset.target);
    if (!input) return;
    input.type = "password";
    btn.querySelector(".eye-open").classList.remove("d-none");
    btn.querySelector(".eye-closed").classList.add("d-none");
    btn.setAttribute("aria-label", "Show password");
  });
}

function switchMode(nextMode, { keepFile = true } = {}) {
  mode = nextMode;
  $("password").value = "";
  $("new_password").value = "";
  $("confirm").value = "";
  $("recovery_key").value = "";
  resetPasswordVisibility();
  $("rk-format-badge").textContent = "52 Base32 chars";
  $("rk-format-badge").className = "rk-format-badge";
  updateStrengthUI("", "pw-strength-wrap", "pw-strength-label", "pw-checks");
  updateStrengthUI("", "new-pw-strength-wrap", "new-pw-strength-label", "new-pw-checks");
  clearFeedback();
  if (!keepFile) clearSelectedFile();
  render();
  if (keepFile && selectedFile && mode === "inspect" && inspectedInfo) {
    showDetails(inspectedInfo);
  }
}

// File selection & smart inspection
function clearSelectedFile() {
  selectedFile = null;
  inspectedInfo = null;
  fileInput.value = "";
  dropzone.classList.remove("has-file");
  $("dropzone-empty").classList.remove("d-none");
  $("file-card").classList.add("d-none");
  $("smart-banner").classList.add("d-none");
  updateSidebar();
}

function renderSmartBanner() {
  const banner = $("smart-banner");
  banner.replaceChildren();
  if (!selectedFile || !inspectedInfo) {
    banner.classList.add("d-none");
    return;
  }

  const text = document.createElement("span");
  if (mode === "encrypt") {
    text.textContent = `Detected Keyfold v${inspectedInfo.format_version} file (${inspectedInfo.algorithm}).`;
    const actions = document.createElement("div");
    actions.className = "smart-banner-actions";

    const btnDec = document.createElement("button");
    btnDec.type = "button";
    btnDec.className = "btn-smart";
    btnDec.textContent = "Switch to Decrypt";
    btnDec.addEventListener("click", () => switchMode("decrypt", { keepFile: true }));

    const btnIns = document.createElement("button");
    btnIns.type = "button";
    btnIns.className = "btn-smart";
    btnIns.textContent = "View details";
    btnIns.addEventListener("click", () => switchMode("inspect", { keepFile: true }));

    actions.append(btnDec, btnIns);
    banner.append(text, actions);
  } else {
    const rkLabel = inspectedInfo.has_recovery_key ? "Recovery key available" : "No recovery key";
    text.textContent = `Detected: ${inspectedInfo.algorithm} · ${inspectedInfo.key_derivation} · ${rkLabel}`;
    banner.append(text);
  }
  banner.classList.remove("d-none");
}

async function autoInspectFile(file) {
  const seq = ++inspectSeq;
  if (file.size > 10 * 1024 * 1024 && mode !== "inspect") return;
  if (mode === "encrypt" && !file.name.toLowerCase().endsWith(".enc")) return;

  const data = new FormData();
  data.append("file", file);
  try {
    const res = await fetch("/inspect", { method: "POST", body: data });
    if (seq !== inspectSeq) return;
    if (!res.ok) {
      if (mode === "inspect") {
        const err = await res.json().catch(() => ({}));
        say(err.error || "This file is not a valid Keyfold .enc file.", "danger");
      }
      return;
    }
    inspectedInfo = await res.json();
    render();
    if (mode === "inspect") showDetails(inspectedInfo);
  } catch {
    /* ignore background inspect errors */
  }
}

function handleFileSelect(file) {
  clearFeedback();
  if (!file) {
    clearSelectedFile();
    return;
  }
  if (file.size > MAX_MB * 1024 * 1024) {
    clearSelectedFile();
    say(`"${file.name}" is ${formatSize(file.size)}, which exceeds the ${MAX_MB} MB limit.`, "danger");
    return;
  }

  selectedFile = file;
  inspectedInfo = null;
  $("file-name").textContent = file.name;
  $("file-size").textContent = formatSize(file.size);
  $("file-enc-badge").classList.toggle("d-none", !file.name.toLowerCase().endsWith(".enc"));

  dropzone.classList.add("has-file");
  $("dropzone-empty").classList.add("d-none");
  $("file-card").classList.remove("d-none");
  renderSmartBanner();
  autoInspectFile(file);
}

// Dropzone events
dropzone.addEventListener("click", (e) => {
  if (e.target.closest("#file-clear")) return;
  fileInput.click();
});

dropzone.addEventListener("keydown", (e) => {
  if (e.target.closest("#file-clear")) return;
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    fileInput.click();
  }
});

fileInput.addEventListener("change", () => handleFileSelect(fileInput.files[0]));

$("file-clear").addEventListener("click", (e) => {
  e.stopPropagation();
  clearSelectedFile();
  clearFeedback();
  render();
});

["dragenter", "dragover"].forEach((ev) => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.add("is-dragover");
  });
});

["dragleave", "drop"].forEach((ev) => {
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.remove("is-dragover");
  });
});

dropzone.addEventListener("drop", (e) => {
  const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (file) handleFileSelect(file);
});

// Details renderer
function showDetails(info) {
  const labels = [
    ["format_version", "Format version", `v${info.format_version}`],
    ["algorithm", "Algorithm", info.algorithm],
    ["key_derivation", "Key derivation", info.key_derivation],
    ["has_recovery_key", "Recovery key", info.has_recovery_key ? "Configured" : "Not set"],
    ["encrypted_size", "Encrypted size", formatSize(info.encrypted_size)],
  ];
  const dl = $("details");
  dl.replaceChildren();
  labels.forEach(([, title, value]) => {
    const box = document.createElement("div");
    box.className = "detail-item";
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = title;
    dd.textContent = value;
    box.append(dt, dd);
    dl.appendChild(box);
  });
  $("details-wrap").classList.remove("d-none");
}

$("details-to-decrypt").addEventListener("click", () => switchMode("decrypt", { keepFile: true }));
$("details-to-reset").addEventListener("click", () => switchMode("reset", { keepFile: true }));

// XHR request with upload progress
function submitWithProgress(url, formData) {
  const wrap = $("progress-wrap");
  const fill = $("progress-fill");
  const stage = $("progress-stage");
  const pct = $("progress-pct");

  wrap.classList.remove("d-none");
  fill.classList.remove("is-indeterminate");
  fill.style.width = "0%";
  stage.textContent = "Uploading file…";
  pct.textContent = "0%";

  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url, true);
    xhr.responseType = "blob";

    xhr.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      const ratio = Math.min(100, Math.round((e.loaded / e.total) * 100));
      fill.style.width = `${ratio}%`;
      pct.textContent = `${ratio}%`;
    };

    xhr.upload.onload = () => {
      stage.textContent = mode === "inspect" ? "Inspecting header…" : "Deriving key & processing…";
      pct.textContent = "100%";
      fill.classList.add("is-indeterminate");
    };

    xhr.onload = async () => {
      wrap.classList.add("d-none");
      fill.classList.remove("is-indeterminate");

      if (xhr.status >= 400) {
        let message = "Something went wrong. Try again.";
        try {
          const parsed = JSON.parse(await xhr.response.text());
          if (parsed.error) message = parsed.error;
        } catch { /* fallback message */ }
        reject(new Error(message));
        return;
      }

      resolve({
        blob: xhr.response,
        downloadName: xhr.getResponseHeader("X-Download-Name") || "download",
        recoveryKey: xhr.getResponseHeader("X-Recovery-Key"),
      });
    };

    xhr.onerror = () => {
      wrap.classList.add("d-none");
      fill.classList.remove("is-indeterminate");
      reject(new Error("Network error while contacting server."));
    };

    xhr.send(formData);
  });
}

// Form submission
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearFeedback();

  const file = selectedFile || fileInput.files[0];
  const pw = $("password").value;
  const rk = $("recovery_key").value;

  if (!file) return say("Choose or drop a file first.", "danger");

  const data = new FormData();
  data.append("file", file);

  if (mode === "encrypt") {
    if (pw.length < MIN_PW) return say(`Use a password with at least ${MIN_PW} characters.`, "danger");
    if (pw !== $("confirm").value) return say("The two passwords don't match.", "danger");
    data.append("password", pw);
    data.append("algorithm", $("algorithm").value);
    data.append("kdf", $("kdf").value);
    data.append("recovery", $("recovery").checked ? "1" : "0");
  } else if (mode !== "inspect") {
    if (useRecovery() ? !rk.trim() : !pw) {
      return say(useRecovery() ? "Enter the recovery key." : "Enter the password.", "danger");
    }
    data.append(useRecovery() ? "recovery_key" : "password", useRecovery() ? rk : pw);
    if (mode === "reset") {
      const newPw = $("new_password").value;
      if (newPw.length < MIN_PW) return say(`Use a new password with at least ${MIN_PW} characters.`, "danger");
      if (newPw !== $("confirm").value) return say("The two new passwords don't match.", "danger");
      data.append("new_password", newPw);
    }
  }

  submitBtn.disabled = true;
  btnSpinner.classList.remove("d-none");
  const prevLabel = submitText.textContent;
  submitText.textContent = "Working…";

  try {
    const res = await submitWithProgress(`/${mode}`, data);
    if (mode === "inspect") {
      inspectedInfo = JSON.parse(await res.blob.text());
      showDetails(inspectedInfo);
      render();
      return;
    }

    saveBlob(res.blob, res.downloadName);
    form.reset();
    resetPasswordVisibility();
    clearSelectedFile();
    updateStrengthUI("", "pw-strength-wrap", "pw-strength-label", "pw-checks");
    updateStrengthUI("", "new-pw-strength-wrap", "new-pw-strength-label", "new-pw-checks");
    render();

    if (res.recoveryKey) {
      $("rk-text").textContent = res.recoveryKey;
      $("rk-ok").checked = false;
      $("rk-done").disabled = true;
      $("recovery-box").classList.remove("d-none");
    }
    say(MODE_META[mode].success, "success");
  } catch (err) {
    say(err.message, "danger");
  } finally {
    submitBtn.disabled = false;
    btnSpinner.classList.add("d-none");
    submitText.textContent = prevLabel;
    loadHistory();
  }
});

// Tab & credential listeners
document.querySelectorAll(".mode-btn").forEach((b) => {
  b.addEventListener("click", () => switchMode(b.dataset.mode, { keepFile: true }));
});

document.querySelector(".mode-switch").addEventListener("keydown", (e) => {
  const tabs = Array.from(document.querySelectorAll(".mode-btn"));
  const idx = tabs.indexOf(document.activeElement);
  if (idx < 0) return;
  if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
    e.preventDefault();
    const next = tabs[(idx + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length];
    next.focus();
    switchMode(next.dataset.mode, { keepFile: true });
  }
});

document.querySelectorAll("input[name=cred]").forEach((r) => {
  r.addEventListener("change", render);
});

// Password visibility toggles
document.querySelectorAll(".pw-toggle").forEach((btn) => {
  btn.addEventListener("click", () => {
    const input = $(btn.dataset.target);
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.querySelector(".eye-open").classList.toggle("d-none", show);
    btn.querySelector(".eye-closed").classList.toggle("d-none", !show);
    btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
  });
});

// Password strength & match live listeners
$("password").addEventListener("input", (e) => {
  if (mode === "encrypt") {
    updateStrengthUI(e.target.value, "pw-strength-wrap", "pw-strength-label", "pw-checks");
    updateConfirmMatch();
  }
});

$("new_password").addEventListener("input", (e) => {
  updateStrengthUI(e.target.value, "new-pw-strength-wrap", "new-pw-strength-label", "new-pw-checks");
  updateConfirmMatch();
});

$("confirm").addEventListener("input", updateConfirmMatch);

function fillGeneratedPassword(inputId, wrapId, labelId, checksId) {
  const generated = generateStrongPassword();
  const input = $(inputId);
  input.value = generated;
  $("confirm").value = generated;
  input.type = "text";
  const toggle = document.querySelector(`.pw-toggle[data-target="${inputId}"]`);
  if (toggle) {
    toggle.querySelector(".eye-open").classList.add("d-none");
    toggle.querySelector(".eye-closed").classList.remove("d-none");
    toggle.setAttribute("aria-label", "Hide password");
  }
  updateStrengthUI(generated, wrapId, labelId, checksId);
  updateConfirmMatch();
  if (navigator.clipboard) navigator.clipboard.writeText(generated).catch(() => {});
  toast("Strong password generated and copied");
}

$("gen-pw").addEventListener("click", () => {
  fillGeneratedPassword("password", "pw-strength-wrap", "pw-strength-label", "pw-checks");
});

$("gen-new-pw").addEventListener("click", () => {
  fillGeneratedPassword("new_password", "new-pw-strength-wrap", "new-pw-strength-label", "new-pw-checks");
});

// Recovery key input validation badge
$("recovery_key").addEventListener("input", (e) => {
  const clean = e.target.value.replace(/[-\s]/g, "").toUpperCase();
  const badge = $("rk-format-badge");
  if (!clean) {
    badge.textContent = "52 Base32 chars";
    badge.className = "rk-format-badge";
    return;
  }
  const validChars = /^[A-Z2-7]+$/.test(clean);
  if (validChars && clean.length === 52) {
    badge.textContent = "Valid format";
    badge.className = "rk-format-badge is-valid";
  } else {
    badge.textContent = validChars ? `${clean.length}/52 chars` : "Invalid character";
    badge.className = "rk-format-badge is-invalid";
  }
});

// Algorithm / KDF / Recovery checkbox live sidebar sync
["algorithm", "kdf", "recovery"].forEach((id) => {
  $(id).addEventListener("change", updateSidebar);
});

// Interactive envelope diagram segments
document.querySelectorAll(".env-seg").forEach((seg) => {
  seg.addEventListener("click", () => {
    document.querySelectorAll(".env-seg").forEach((s) => s.classList.remove("env-active"));
    seg.classList.add("env-active");
    const [title, desc] = SEGMENT_INFO[seg.dataset.seg] || ["", ""];
    $("seg-title").textContent = title;
    $("seg-desc").textContent = desc;
  });
});

// Recovery key vault actions
$("rk-copy").addEventListener("click", () => {
  const keyText = $("rk-text").textContent;
  if (!navigator.clipboard) return say("Clipboard access unavailable here; copy the key manually.", "danger");
  navigator.clipboard.writeText(keyText).then(() => {
    say("Recovery key copied to clipboard.", "success");
    toast("Recovery key copied");
  }).catch(() => {
    say("Could not copy automatically; please select and copy the key.", "danger");
  });
});

$("rk-save").addEventListener("click", () => {
  const content = `Keyfold recovery key (keep it safe, it unlocks your encrypted file):\n${$("rk-text").textContent}\n`;
  saveBlob(new Blob([content], { type: "text/plain" }), "recovery-key.txt");
  toast("Downloaded recovery-key.txt");
});

$("rk-ok").addEventListener("change", (e) => {
  $("rk-done").disabled = !e.target.checked;
});

$("rk-done").addEventListener("click", () => {
  $("recovery-box").classList.add("d-none");
  $("rk-text").textContent = "";
  $("rk-ok").checked = false;
  $("rk-done").disabled = true;
});

// Global keyboard shortcuts (1-4 switch modes, Esc clears file)
document.addEventListener("keydown", (e) => {
  const tag = document.activeElement && document.activeElement.tagName;
  const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
  if (e.key === "Escape" && selectedFile) {
    clearSelectedFile();
    clearFeedback();
    render();
    toast("File selection cleared");
    return;
  }
  if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
  const map = { "1": "encrypt", "2": "decrypt", "3": "reset", "4": "inspect" };
  if (map[e.key]) switchMode(map[e.key], { keepFile: true });
});

// History loading, filtering & search
function makeCell(content, className, title) {
  const td = document.createElement("td");
  if (className) td.className = className;
  if (title) td.title = title;
  if (typeof content === "string") td.textContent = content;
  else td.appendChild(content);
  return td;
}

function renderHistory() {
  const query = $("history-search").value.trim().toLowerCase();
  const filtered = historyRows.filter((r) => {
    const matchFilter = historyFilter === "all"
      || (historyFilter === "failed" ? r.status === "failed" : r.action === historyFilter);
    const matchQuery = !query || r.filename.toLowerCase().includes(query) || r.algorithm.toLowerCase().includes(query);
    return matchFilter && matchQuery;
  });

  $("history-count").textContent = String(historyRows.length);
  const okCount = historyRows.filter((r) => r.status === "success").length;
  const failCount = historyRows.length - okCount;
  $("history-stats").textContent = historyRows.length
    ? `${okCount} succeeded${failCount ? ` · ${failCount} failed` : ""}`
    : "";

  const actionLabel = { encrypt: "Encrypted", decrypt: "Decrypted", reset: "Password reset" };

  $("history-body").replaceChildren(...filtered.map((r) => {
    const tr = document.createElement("tr");

    const actChip = document.createElement("span");
    actChip.className = "action-chip";
    actChip.textContent = actionLabel[r.action] || r.action;

    const statusChip = document.createElement("span");
    statusChip.className = `status-chip status-${r.status}`;
    statusChip.textContent = r.status === "success" ? "Done" : "Failed";

    const fullDate = new Date(r.created_at).toLocaleString();
    tr.append(
      makeCell(formatRelativeTime(r.created_at), "text-nowrap", fullDate),
      makeCell(r.filename, "file"),
      makeCell(formatSize(r.size_bytes || 0), "mono text-nowrap"),
      makeCell(actChip),
      makeCell(r.algorithm, "mono"),
      makeCell(statusChip),
    );
    return tr;
  }));

  const empty = $("history-empty");
  empty.classList.toggle("d-none", filtered.length > 0);
  $("history-empty-text").textContent = historyRows.length === 0
    ? "No encryption activity recorded yet."
    : "No activity entries match your current filter.";
}

async function loadHistory() {
  try {
    historyRows = await (await fetch("/history")).json();
    renderHistory();
  } catch {
    /* history is optional */
  }
}

document.querySelectorAll(".filter-pill").forEach((pill) => {
  pill.addEventListener("click", () => {
    historyFilter = pill.dataset.filter;
    document.querySelectorAll(".filter-pill").forEach((p) => p.classList.toggle("active", p === pill));
    renderHistory();
  });
});

$("history-search").addEventListener("input", renderHistory);

$("history-refresh").addEventListener("click", async () => {
  const btn = $("history-refresh");
  btn.classList.add("is-spinning");
  await loadHistory();
  setTimeout(() => btn.classList.remove("is-spinning"), 400);
});

// Boot
render();
loadHistory();
