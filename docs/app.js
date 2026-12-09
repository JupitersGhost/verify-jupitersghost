const TARGET_ORIGIN = "https://jupitersghost.com";

let wasmInstancePromise = null;

async function loadWasm() {
  if (!wasmInstancePromise) {
    wasmInstancePromise = (async () => {
      const res = await fetch("chaos_verify_wasm.wasm", { cache: "no-store" });
      if (!res.ok) throw new Error("Could not load chaos_verify_wasm.wasm");
      const bytes = await res.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      return instance.exports;
    })();
  }
  return wasmInstancePromise;
}

function bytesToBase64(uint8) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < uint8.length; i += chunk) {
    binary += String.fromCharCode(...uint8.subarray(i, i + chunk));
  }
  return btoa(binary);
}

async function fetchBytes(url) {
  const res = await fetch(url, { mode: "cors", cache: "no-store" });
  if (!res.ok) throw new Error(`${url} returned HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

function resolveVersionedAsset(indexHtml, rel) {
  const needle = `${rel}?`;
  for (const q of ['"', "'"]) {
    const start = indexHtml.indexOf(`${q}${needle}`);
    if (start !== -1) {
      const rest = indexHtml.slice(start + 1);
      const end = rest.indexOf(q);
      if (end !== -1) {
        const candidate = rest.slice(0, end);
        if (candidate.length <= rel.length + 96 && /^[A-Za-z0-9._/?=&-]+$/.test(candidate)) {
          return candidate;
        }
      }
    }
  }
  return rel;
}

function esc(value) {
  return String(value ?? "").replace(/[&<>'"]/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[c]
  ));
}

async function runVerification() {
  const badge = document.getElementById("verdict-badge");
  const text = document.getElementById("verdict-text");
  const meta = document.getElementById("meta-grid");
  const list = document.getElementById("check-list");
  const btn = document.getElementById("recheck-btn");

  btn.disabled = true;
  badge.className = "badge is-pending";
  badge.textContent = "Verifying...";
  text.textContent = "Fetching live files from jupitersghost.com and checking post-quantum signatures...";
  meta.classList.add("hidden");
  list.innerHTML = "";

  try {
    const wasm = await loadWasm();
    const [aoiBytes, manifestBytes, indexBytes] = await Promise.all([
      fetchBytes(`${TARGET_ORIGIN}/.well-known/aoi-key.json`),
      fetchBytes(`${TARGET_ORIGIN}/.well-known/spectre-manifest.json`),
      fetchBytes(`${TARGET_ORIGIN}/index.html`),
    ]);

    const manifestOuter = JSON.parse(new TextDecoder().decode(manifestBytes));
    const manifestRec = JSON.parse(manifestOuter.signed_json || "{}");
    const indexHtml = new TextDecoder().decode(indexBytes);
    const filesB64 = { "index.html": bytesToBase64(indexBytes) };

    const rels = Object.keys(manifestRec.files || {});
    await Promise.all(rels.map(async (rel) => {
      if (rel === "index.html" || rel === ".well-known/aoi-key.json") return;
      const fetchPath = resolveVersionedAsset(indexHtml, rel);
      const raw = await fetchBytes(`${TARGET_ORIGIN}/${fetchPath}`);
      filesB64[rel] = bytesToBase64(raw);
    }));

    const payloadBytes = new TextEncoder().encode(JSON.stringify({
      aoi_key_b64: bytesToBase64(aoiBytes),
      manifest_b64: bytesToBase64(manifestBytes),
      files_b64: filesB64,
    }));

    const inPtr = wasm.wasm_alloc(payloadBytes.length);
    new Uint8Array(wasm.memory.buffer, inPtr, payloadBytes.length).set(payloadBytes);
    const packed = wasm.verify_site_json(inPtr, payloadBytes.length);
    wasm.wasm_dealloc(inPtr, payloadBytes.length);

    const outPtr = Number(packed >> 32n);
    const outLen = Number(packed & 0xffffffffn);
    const reportBytes = new Uint8Array(wasm.memory.buffer, outPtr, outLen).slice();
    wasm.wasm_dealloc(outPtr, outLen);

    const report = JSON.parse(new TextDecoder().decode(reportBytes));

    if (report.ok) {
      badge.className = "badge is-ok";
      badge.textContent = "Post-quantum verified";
      text.textContent = `All ${report.files_verified} live site files, the site ML-DSA-87 manifest signature, and the Chaos Blue ML-DSA-87 + SLH-DSA-SHAKE-256f root certificate matched pinned keys.`;
    } else {
      badge.className = "badge is-bad";
      badge.textContent = "Verification failed";
      text.textContent = report.error || "One or more cryptographic checks failed.";
    }

    const signedAt = report.signed_at ? new Date(report.signed_at).toLocaleString() : "Unknown";
    const chaosLabel = report.entropy_mode === "hybrid-aoi+os-csprng"
      ? "Active (physical guitar/hardware entropy + OS CSPRNG)"
      : (report.entropy_mode || "Unknown");
    meta.innerHTML = `
      <dt>Target site</dt><dd>${esc(report.site || "jupitersghost.com")}</dd>
      <dt>Security level</dt><dd>${esc(report.security_level || "NIST Category 5")}</dd>
      <dt>Chaos Blue</dt><dd>${esc(chaosLabel)}</dd>
      <dt>Last signed</dt><dd>${esc(signedAt)}</dd>
      <dt>Pinned site key</dt><dd class="mono">${esc(report.shiori_fp)}</dd>
      <dt>Chaos Blue root key</dt><dd class="mono">${esc(report.aoi_id)}</dd>
    `;
    meta.classList.remove("hidden");

    list.innerHTML = (report.checks || []).map((c) => (
      `<li class="check-item"><strong class="${c.ok ? "ok" : "bad"}">${c.ok ? "PASS" : "FAIL"} · ${esc(c.label)}</strong><span>${esc(c.detail)}</span></li>`
    )).join("");
  } catch (err) {
    badge.className = "badge is-bad";
    badge.textContent = "Could not verify";
    text.textContent = `Fetch or verification error: ${err.message}. Make sure CORS is enabled for https://verify.jupitersghost.com on jupitersghost.com.`;
  } finally {
    btn.disabled = false;
  }
}

document.getElementById("recheck-btn").addEventListener("click", () => { void runVerification(); });
void runVerification();
