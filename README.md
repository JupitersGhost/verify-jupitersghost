# verify.jupitersghost.com

Independent, off-network NIST Category 5 post-quantum verifier for `https://jupitersghost.com`, compiled from Rust (`ml-dsa`, `fips205`, `sha3`) to WebAssembly and hosted on GitHub Pages.

## Pinned Keys (Compiled Into `docs/chaos_verify_wasm.wasm`)
- **Shiori `ML-DSA-87` fingerprint:** `11cb914a230de442f87ed540b07d4e50`
- **Aoi `aoi-public-v2` birth certificate ID (`ML-DSA-87` + `SLH-DSA-SHAKE-256f`):** `3f0d4ae6b6ec9677bebaa207de4362fc`
- **Aoi `ML-KEM-1024` backup key fingerprint:** `3d4a69a0fdc92e8ac4b0d73eebf860b4`

## Rebuild WASM
```bash
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/chaos_verify_wasm.wasm docs/chaos_verify_wasm.wasm
```

## Deploy to GitHub Pages
1. Push this repo to GitHub (public repository).
2. In **Settings -> Pages**, set Source to **Deploy from a branch**, Branch **`main`**, folder **`/docs`**.
3. Set Custom domain to **`verify.jupitersghost.com`** and enable **Enforce HTTPS**.
4. In Cloudflare DNS for `jupitersghost.com`, add a **CNAME** record: `verify` -> `jupitersghost.github.io` (DNS only / grey cloud first so GitHub provisions TLS).
5. On Shiori, add `add_header Access-Control-Allow-Origin "https://verify.jupitersghost.com" always;` to `/etc/nginx/conf.d/jupitersghost.conf` so browsers on `verify.jupitersghost.com` can fetch the public files from `jupitersghost.com`.
