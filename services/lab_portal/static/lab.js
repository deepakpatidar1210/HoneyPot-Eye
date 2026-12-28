let sessionId = `shop-${Math.random().toString(16).slice(2, 8)}`;
let currentUser = "admin@novastore.local";
let cartCount = 0;

const esc = (v) => String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function toast(_msg) {
  // Keep storefront clean without SOC status banners.
}

function setSignedIn(isSignedIn) {
  document.getElementById("btn-open-login").classList.toggle("hidden", isSignedIn);
  document.getElementById("btn-sign-out").classList.toggle("hidden", !isSignedIn);
}

// Cart demo counter
document.querySelectorAll(".add-cart").forEach((btn) => {
  btn.addEventListener("click", () => {
    cartCount += 1;
    document.getElementById("cart-count").textContent = cartCount;
  });
});

// Sign Out
document.getElementById("btn-sign-out").addEventListener("click", () => {
  setSignedIn(false);
  document.getElementById("shell-section").classList.add("hidden");
  document.getElementById("view-admin").classList.add("hidden");
  document.getElementById("view-store").classList.remove("hidden");
});

// Product search (logs HTTP telemetry to SOC when searching)
document.getElementById("search-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = document.getElementById("search-input").value.trim();
  const res = await fetch(`/api/products?q=${encodeURIComponent(q)}&sid=${encodeURIComponent(sessionId)}`);
  const data = await res.json();
  document.getElementById("product-grid").innerHTML = (data.products || []).map((p) => `
    <article class="card">
      <span class="tag">${esc(p.tag)}</span>
      <div class="cat">${esc(p.category)}</div>
      <h3>${esc(p.name)}</h3>
      <div class="card-foot">
        <div><strong class="price">$${p.price}</strong><span class="rating">&#9733; ${esc(p.rating)}</span></div>
        <button class="btn btn-outline" onclick="document.getElementById('cart-count').textContent=++cartCount">Add to Cart</button>
      </div>
    </article>`).join("") || `<p class="muted">No products matched "${esc(q)}".</p>`;
  if (q) toast(`Search logged to SOC: "${q.slice(0, 32)}"`);
});

// Login modal
document.getElementById("btn-open-login").addEventListener("click", () => {
  document.getElementById("login-modal").classList.remove("hidden");
});
document.getElementById("btn-close-login").addEventListener("click", () => {
  document.getElementById("login-modal").classList.add("hidden");
});
document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = document.getElementById("login-user").value.trim();
  const password = document.getElementById("login-pass").value;
  const errEl = document.getElementById("login-err");
  errEl.style.display = "none";
  sessionId = `shop-${Math.random().toString(16).slice(2, 8)}`;
  const res = await fetch("/lab/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password, session_id: sessionId }),
  });
  const data = await res.json();
  if (!res.ok) {
    errEl.textContent = data.error || "Invalid email or password.";
    errEl.style.display = "block";
    toast(`Failed login logged to SOC (T1110): ${username}`);
    return;
  }
  currentUser = data.username;
  setSignedIn(true);
  document.getElementById("login-modal").classList.add("hidden");
  document.getElementById("view-store").classList.add("hidden");
  document.getElementById("view-admin").classList.remove("hidden");
  document.getElementById("admin-user").textContent = currentUser;
  document.getElementById("admin-sid").textContent = sessionId;
});

// Back to store
document.getElementById("btn-back-store").addEventListener("click", () => {
  document.getElementById("view-admin").classList.add("hidden");
  document.getElementById("view-store").classList.remove("hidden");
});
document.getElementById("nav-home").addEventListener("click", (e) => {
  e.preventDefault();
  document.getElementById("view-admin").classList.add("hidden");
  document.getElementById("view-store").classList.remove("hidden");
});

// Stage 3 -> Stage 4: Diagnostic trap unlocks fake shell
document.getElementById("btn-trigger-diag").addEventListener("click", async () => {
  const res = await fetch("/lab/admin_probe", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session_id: sessionId, username: currentUser }),
  });
  const data = await res.json();
  if (!res.ok) return toast(data.error || "Collector error");
  document.getElementById("shell-section").classList.remove("hidden");
  document.getElementById("shell-section").scrollIntoView({ behavior: "smooth" });
  toast("CRITICAL T1505 alert sent to SOC → Fake shell unlocked");
});

// Stage 4: In-memory decoy shell
async function runShell(cmd) {
  const term = document.getElementById("shell-output");
  const res = await fetch("/lab/shell", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ cmd, session_id: sessionId }),
  });
  const data = await res.json();
  if (!res.ok) {
    term.textContent += `\n[error] ${data.error || "request failed"}`;
    return;
  }
  const tags = (data.event.mitre_techniques || []).join(", ");
  const cwd = data.cwd || "/var/www/novastore";
  const promptEl = document.querySelector(".shell-input .prompt");
  if (promptEl) promptEl.textContent = `www-data@novastore-web-01:${cwd}$`;
  document.getElementById("shell-mitre").textContent = `Last MITRE: ${tags} (${data.event.severity.toUpperCase()})`;
  if (data.output === "__CLEAR__") {
    term.textContent = "";
    return;
  }
  term.textContent += `\nwww-data@novastore-web-01:${cwd}$ ${cmd}${data.output ? "\n" + data.output : ""}`;
  term.scrollTop = term.scrollHeight;
  toast(`Captured "${cmd}" → ${tags}`);
}

document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => runShell(c.dataset.cmd)));
document.getElementById("shell-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const inp = document.getElementById("shell-cmd");
  const cmd = inp.value.trim();
  if (!cmd) return;
  inp.value = "";
  runShell(cmd);
});

// Auto-open login modal when redirected from /old-admin or /wp-login.php
if (new URLSearchParams(window.location.search).get("login") === "1") {
  document.getElementById("login-modal").classList.remove("hidden");
}
