// --- Outil 1 : Calculateur IPv4 / CIDR ---
const cidrInput = document.getElementById("cidrInput");
const calcBtn = document.getElementById("calcBtn");
const cidrResult = document.getElementById("cidrResult");

function ipToInt(ip) {
  return ip.split(".").reduce((acc, oct) => (acc << 8) + parseInt(oct, 10), 0) >>> 0;
}

function intToIp(int) {
  return [
    (int >>> 24) & 255,
    (int >>> 16) & 255,
    (int >>> 8) & 255,
    int & 255
  ].join(".");
}

function calculateCIDR() {
  const value = cidrInput.value.trim();
  const parts = value.split("/");

  if (parts.length !== 2) {
    cidrResult.innerHTML = `<span style="color:#f87171;">Format invalide. Exemple : 192.168.1.0/24</span>`;
    return;
  }

  const ipStr = parts[0];
  const prefix = parseInt(parts[1], 10);
  const octets = ipStr.split(".").map(Number);

  if (
    octets.length !== 4 ||
    octets.some((o) => isNaN(o) || o < 0 || o > 255) ||
    isNaN(prefix) || prefix < 0 || prefix > 32
  ) {
    cidrResult.innerHTML = `<span style="color:#f87171;">Adresse IP ou masque CIDR invalide.</span>`;
    return;
  }

  const ipInt = ipToInt(ipStr);
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const network = (ipInt & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const totalHosts = Math.pow(2, 32 - prefix);
  const usableHosts = prefix >= 31 ? totalHosts : totalHosts - 2;
  const firstIp = prefix >= 31 ? network : network + 1;
  const lastIp = prefix >= 31 ? broadcast : broadcast - 1;

  cidrResult.innerHTML = `
    <div class="result-row"><span>Masque</span><strong>${intToIp(mask)}</strong></div>
    <div class="result-row"><span>Adresse réseau</span><strong>${intToIp(network)}</strong></div>
    <div class="result-row"><span>1ère IP utilisable</span><strong>${intToIp(firstIp)}</strong></div>
    <div class="result-row"><span>Dernière IP utilisable</span><strong>${intToIp(lastIp)}</strong></div>
    <div class="result-row"><span>Broadcast</span><strong>${intToIp(broadcast)}</strong></div>
    <div class="result-row"><span>Hôtes utilisables</span><strong style="color:#38bdf8;">${usableHosts.toLocaleString("fr-FR")}</strong></div>
  `;
}

calcBtn.addEventListener("click", calculateCIDR);
cidrInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") calculateCIDR();
});

document.querySelectorAll(".chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    cidrInput.value = chip.dataset.cidr;
    calculateCIDR();
  });
});

calculateCIDR();

// --- Outil 2 : Vérificateur de Mot de Passe (100% local) ---
const pwdInput = document.getElementById("pwdInput");
const strengthFill = document.getElementById("strengthFill");
const pwdResult = document.getElementById("pwdResult");

function checkPassword(pwd) {
  if (!pwd) {
    strengthFill.style.width = "0%";
    pwdResult.innerHTML = `<span class="muted">En attente d'un mot de passe à analyser...</span>`;
    return;
  }

  let score = 0;
  const tips = [];

  if (pwd.length >= 8) score++; else tips.push("8+ caractères");
  if (pwd.length >= 12) score++; else tips.push("12+ caractères");
  if (/[A-Z]/.test(pwd)) score++; else tips.push("1 majuscule");
  if (/[0-9]/.test(pwd)) score++; else tips.push("1 chiffre");
  if (/[^A-Za-z0-9]/.test(pwd)) score++; else tips.push("1 symbole");

  const levels = [
    { label: "Très faible", color: "#ef4444", width: "20%" },
    { label: "Faible", color: "#f97316", width: "40%" },
    { label: "Moyen", color: "#eab308", width: "60%" },
    { label: "Bon", color: "#22c55e", width: "80%" },
    { label: "Très fort", color: "#38bdf8", width: "100%" }
  ];

  const level = levels[Math.max(0, score - 1)];
  strengthFill.style.width = level.width;
  strengthFill.style.backgroundColor = level.color;

  pwdResult.innerHTML = `
    <div class="result-row"><span>Niveau</span><strong style="color:${level.color};">${level.label}</strong></div>
    <div class="result-row"><span>Longueur</span><strong>${pwd.length} caractères</strong></div>
    <div style="margin-top:6px; font-size:0.85rem; color:${tips.length ? "#cbd5e1" : "#22c55e"};">
      ${tips.length ? `À ajouter : ${tips.join(", ")}` : "Solide ! Rien à ajouter."}
    </div>
  `;
}

pwdInput.addEventListener("input", () => checkPassword(pwdInput.value));

// --- Outil 3 : Générateur de Mot de Passe ---
const lengthRange = document.getElementById("lengthRange");
const lengthVal = document.getElementById("lengthVal");
const optUpper = document.getElementById("optUpper");
const optNum = document.getElementById("optNum");
const optSym = document.getElementById("optSym");
const genResult = document.getElementById("genResult");
const genBtn = document.getElementById("genBtn");
const copyBtn = document.getElementById("copyBtn");

function generatePassword() {
  const len = parseInt(lengthRange.value, 10);
  let chars = "abcdefghijklmnopqrstuvwxyz";
  if (optUpper.checked) chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  if (optNum.checked) chars += "0123456789";
  if (optSym.checked) chars += "!@#$%^&*()-_=+[]{}";

  const array = new Uint32Array(len);
  crypto.getRandomValues(array);
  let pwd = "";
  for (let i = 0; i < len; i++) {
    pwd += chars[array[i] % chars.length];
  }
  genResult.value = pwd;
}

lengthRange.addEventListener("input", () => {
  lengthVal.textContent = lengthRange.value;
  generatePassword();
});

[optUpper, optNum, optSym].forEach((el) => el.addEventListener("change", generatePassword));
genBtn.addEventListener("click", generatePassword);

copyBtn.addEventListener("click", () => {
  navigator.clipboard.writeText(genResult.value).then(() => {
    const old = copyBtn.textContent;
    copyBtn.textContent = "Copié !";
    setTimeout(() => (copyBtn.textContent = old), 1500);
  });
});

generatePassword();