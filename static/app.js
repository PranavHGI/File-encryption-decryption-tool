const $ = (id) => document.getElementById(id);
const form = $("tool-form"), msg = $("message"), btn = $("submit-btn");
let mode = "encrypt";

const GROUPS = { encrypt: ["g-pass", "g-confirm", "g-options"], decrypt: ["g-cred", "g-pass", "g-rec"],
                 reset: ["g-cred", "g-pass", "g-rec", "g-new"], inspect: [] };
const TEXT = { encrypt: ["File to encrypt", "Encrypt and download", "Encrypted. Your download has started."],
               decrypt: ["Encrypted file (.enc)", "Decrypt and download", "Decrypted. Your download has started."],
               reset: ["Encrypted file (.enc)", "Set new password and download", "Password changed. Download the updated file."],
               inspect: ["Encrypted file (.enc)", "Show file details", ""] };
const useRecovery = () => document.querySelector("input[name=cred]:checked").value === "recovery";

function render() {
  const show = new Set(GROUPS[mode]);
  if (mode === "decrypt" || mode === "reset") show.delete(useRecovery() ? "g-pass" : "g-rec");
  document.querySelectorAll(".grp").forEach((g) => g.classList.toggle("d-none", !show.has(g.id)));
  $("file-label").textContent = TEXT[mode][0];
  btn.textContent = TEXT[mode][1];
  $("pass-label").textContent = mode === "reset" ? "Current password" : "Password";
  $("pass-help").classList.toggle("d-none", mode !== "encrypt");
  $("lost-note").classList.toggle("d-none", mode !== "decrypt");
  document.querySelectorAll(".mode-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
}

function say(text, kind) { msg.textContent = text; msg.className = "alert alert-" + kind; }
function clearUi() { msg.className = "alert d-none"; $("details").classList.add("d-none"); }

function save(blob, name) {
  const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: name });
  document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(a.href);
}

const size = (n) => (n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB");
const cell = (text, cls) => { const td = document.createElement("td"); td.textContent = text; if (cls) td.className = cls; return td; };

async function loadHistory() {
  try {
    const rows = await (await fetch("/history")).json();
    $("history-body").replaceChildren(...rows.map((r) => {
      const tr = document.createElement("tr");
      tr.append(cell(new Date(r.created_at).toLocaleString()), cell(r.filename, "file"),
        cell({ encrypt: "Encrypted", decrypt: "Decrypted", reset: "Password reset" }[r.action]),
        cell(r.algorithm), cell(r.status === "success" ? "Done" : "Failed", "status-" + r.status));
      return tr;
    }));
    $("history-empty").classList.toggle("d-none", rows.length > 0);
  } catch { /* history is optional */ }
}

function showDetails(info) {
  const labels = { format_version: "Format version", algorithm: "Algorithm", key_derivation: "Password-to-key method",
                   has_recovery_key: "Recovery key set up", encrypted_size: "Encrypted size" };
  const dl = $("details");
  dl.replaceChildren();
  Object.entries(labels).forEach(([k, label]) => {
    const v = k === "has_recovery_key" ? (info[k] ? "Yes" : "No") : k === "encrypted_size" ? size(info[k]) : info[k];
    const dt = document.createElement("dt"), dd = document.createElement("dd");
    dt.textContent = label; dd.textContent = v; dl.append(dt, dd);
  });
  dl.classList.remove("d-none");
}

form.addEventListener("submit", async (e) => {
  e.preventDefault(); clearUi();
  const file = $("file").files[0], pw = $("password").value, rk = $("recovery_key").value;
  if (!file) return say("Choose a file first.", "danger");
  const data = new FormData(); data.append("file", file);
  if (mode === "encrypt") {
    if (pw.length < 8) return say("Use a password with at least 8 characters.", "danger");
    if (pw !== $("confirm").value) return say("The two passwords don't match.", "danger");
    data.append("password", pw); data.append("algorithm", $("algorithm").value);
    data.append("kdf", $("kdf").value); data.append("recovery", $("recovery").checked ? "1" : "0");
  } else if (mode !== "inspect") {
    if (useRecovery() ? !rk.trim() : !pw) return say(useRecovery() ? "Enter the recovery key." : "Enter the password.", "danger");
    data.append(useRecovery() ? "recovery_key" : "password", useRecovery() ? rk : pw);
    if (mode === "reset") {
      if ($("new_password").value.length < 8) return say("Use a new password with at least 8 characters.", "danger");
      data.append("new_password", $("new_password").value);
    }
  }
  btn.disabled = true; const label = btn.textContent; btn.textContent = "Working…";
  try {
    const res = await fetch("/" + mode, { method: "POST", body: data });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || "Something went wrong. Try again.");
    if (mode === "inspect") { showDetails(await res.json()); return; }
    const key = res.headers.get("X-Recovery-Key");
    save(await res.blob(), res.headers.get("X-Download-Name") || "download");
    form.reset(); render();
    if (key) { $("rk-text").textContent = key; $("recovery-box").classList.remove("d-none"); }
    say(TEXT[mode][2], "success");
  } catch (err) { say(err.message, "danger"); }
  finally { btn.disabled = false; btn.textContent = label; loadHistory(); }
});

document.querySelectorAll(".mode-btn").forEach((b) => b.addEventListener("click", () => { mode = b.dataset.mode; form.reset(); clearUi(); render(); }));
document.querySelectorAll("input[name=cred]").forEach((r) => r.addEventListener("change", render));
$("rk-copy").addEventListener("click", () => navigator.clipboard.writeText($("rk-text").textContent).then(() => say("Recovery key copied.", "success")));
$("rk-save").addEventListener("click", () => save(new Blob([`Keyfold recovery key (keep it safe, it unlocks your encrypted file):\n${$("rk-text").textContent}\n`], { type: "text/plain" }), "recovery-key.txt"));
$("rk-ok").addEventListener("change", (e) => { $("rk-done").disabled = !e.target.checked; });
$("rk-done").addEventListener("click", () => { $("recovery-box").classList.add("d-none"); $("rk-text").textContent = ""; $("rk-ok").checked = false; $("rk-done").disabled = true; });
render(); loadHistory();
