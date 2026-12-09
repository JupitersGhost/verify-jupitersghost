use base64::{engine::general_purpose::STANDARD as B64, Engine};
use fips205::{
    slh_dsa_shake_256f,
    traits::{SerDes as SlhSerDes, Verifier as SlhVerifier},
};
use ml_dsa::{signature::Verifier, MlDsa87, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use std::collections::BTreeMap;

// Pinned out-of-band fingerprints baked into the independent WASM verifier.
const PIN_SHIORI_MLDSA87_FP: &str = "11cb914a230de442f87ed540b07d4e50";
const PIN_AOI_BUNDLE_ID: &str = "3f0d4ae6b6ec9677bebaa207de4362fc";
const PIN_AOI_MLDSA87_FP: &str = "3f0d4ae6b6ec9677bebaa207de4362fc";
const PIN_AOI_SLHDSA_FP: &str = "27a8e465abaf07ac0452dba3e29d8362";
const PIN_AOI_KEM_FP: &str = "3d4a69a0fdc92e8ac4b0d73eebf860b4";
const EXPECTED_SITE: &str = "jupitersghost.com";
const REQUIRED_FILES: &[&str] = &["index.html", ".well-known/aoi-key.json"];
const SLH_CTX: &[u8] = b"aoi/pqc/v2";

#[derive(Deserialize)]
struct VerifyInput {
    aoi_key_b64: String,
    manifest_b64: String,
    files_b64: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct AoiPublicBundle {
    format: String,
    signed_json: String,
    signature_hex: String,
    signer_public_hex: String,
    #[serde(default)]
    slh_dsa_public_hex: Option<String>,
    #[serde(default)]
    slh_dsa_signature_hex: Option<String>,
}

#[derive(Deserialize)]
struct SpectreSignedBundle {
    format: String,
    signed_json: String,
    signature_hex: String,
    signer_public_hex: String,
}

#[derive(Deserialize)]
struct SpectreManifestRecord {
    site: String,
    created: String,
    #[serde(default)]
    security_level: String,
    #[serde(default)]
    entropy_mode: String,
    signer_public_hex: String,
    signer_fingerprint: String,
    #[serde(default)]
    aoi_kem_fingerprint: String,
    files: BTreeMap<String, ManifestFileEntry>,
}

#[derive(Deserialize)]
struct ManifestFileEntry {
    size: u64,
    sha3_512: String,
}

#[derive(Serialize)]
struct CheckRow {
    label: String,
    ok: bool,
    detail: String,
}

#[derive(Serialize)]
struct VerifyReport {
    ok: bool,
    site: String,
    signed_at: String,
    security_level: String,
    entropy_mode: String,
    shiori_fp: String,
    aoi_id: String,
    aoi_kem_fp: String,
    files_verified: usize,
    files_total: usize,
    checks: Vec<CheckRow>,
    error: Option<String>,
}

fn short_sha3_fp(bytes: &[u8]) -> String {
    let digest = Sha3_512::digest(bytes);
    hex::encode(&digest[..16])
}

fn verify_mldsa87(pub_hex: &str, msg: &[u8], sig_hex: &str) -> Result<Vec<u8>, String> {
    let pk_raw = hex::decode(pub_hex.trim()).map_err(|_| "invalid ML-DSA-87 public key hex")?;
    let sig_raw = hex::decode(sig_hex.trim()).map_err(|_| "invalid ML-DSA-87 signature hex")?;
    let pk_arr = pk_raw
        .as_slice()
        .try_into()
        .map_err(|_| "invalid ML-DSA-87 public key length")?;
    let vk = VerifyingKey::<MlDsa87>::decode(&pk_arr);
    let sig = Signature::<MlDsa87>::try_from(sig_raw.as_slice())
        .map_err(|_| "invalid ML-DSA-87 signature encoding")?;
    vk.verify(msg, &sig)
        .map_err(|_| "ML-DSA-87 signature verification failed".to_string())?;
    Ok(pk_raw)
}

fn run_verification(input_bytes: &[u8]) -> VerifyReport {
    let mut checks = Vec::new();
    let fail = |checks: Vec<CheckRow>, msg: String| VerifyReport {
        ok: false,
        site: "jupitersghost.com".into(),
        signed_at: String::new(),
        security_level: String::new(),
        entropy_mode: String::new(),
        shiori_fp: PIN_SHIORI_MLDSA87_FP.into(),
        aoi_id: PIN_AOI_BUNDLE_ID.into(),
        aoi_kem_fp: PIN_AOI_KEM_FP.into(),
        files_verified: 0,
        files_total: 0,
        checks,
        error: Some(msg),
    };

    let input: VerifyInput = match serde_json::from_slice(input_bytes) {
        Ok(v) => v,
        Err(e) => return fail(checks, format!("invalid verifier input JSON: {e}")),
    };

    // 1. Verify Aoi dual-signed birth certificate (ML-DSA-87 + SLH-DSA-SHAKE-256f)
    let aoi_bytes = match B64.decode(input.aoi_key_b64.trim()) {
        Ok(b) => b,
        Err(e) => return fail(checks, format!("decode aoi-key.json: {e}")),
    };
    let aoi_bundle: AoiPublicBundle = match serde_json::from_slice(&aoi_bytes) {
        Ok(b) => b,
        Err(e) => return fail(checks, format!("parse aoi-key.json: {e}")),
    };
    if aoi_bundle.format != "aoi-public-v2" {
        return fail(checks, format!("expected aoi-public-v2, got {}", aoi_bundle.format));
    }
    let aoi_mldsa_pk_raw = match verify_mldsa87(
        &aoi_bundle.signer_public_hex,
        aoi_bundle.signed_json.as_bytes(),
        &aoi_bundle.signature_hex,
    ) {
        Ok(pk) => pk,
        Err(e) => {
            checks.push(CheckRow { label: "Chaos Blue ML-DSA-87".into(), ok: false, detail: e.clone() });
            return fail(checks, e);
        }
    };
    let aoi_mldsa_fp = short_sha3_fp(&aoi_mldsa_pk_raw);
    if aoi_mldsa_fp != PIN_AOI_MLDSA87_FP {
        let msg = format!("Chaos Blue ML-DSA-87 signing key pin mismatch ({aoi_mldsa_fp} != {PIN_AOI_MLDSA87_FP})");
        checks.push(CheckRow { label: "Chaos Blue ML-DSA-87 Key Pin".into(), ok: false, detail: msg.clone() });
        return fail(checks, msg);
    }
    let aoi_rec: serde_json::Value = match serde_json::from_str(&aoi_bundle.signed_json) {
        Ok(v) => v,
        Err(e) => return fail(checks, format!("parse Aoi signed_json: {e}")),
    };
    if aoi_rec["signer_public_hex"].as_str() != Some(aoi_bundle.signer_public_hex.as_str()) {
        return fail(checks, "Chaos Blue ML-DSA-87 signer mismatch".into());
    }
    let slh_pk_hex = match aoi_bundle.slh_dsa_public_hex.as_deref() {
        Some(v) => v,
        None => return fail(checks, "missing SLH-DSA public key".into()),
    };
    let slh_sig_hex = match aoi_bundle.slh_dsa_signature_hex.as_deref() {
        Some(v) => v,
        None => return fail(checks, "missing SLH-DSA signature".into()),
    };
    if aoi_rec["slh_dsa_public_hex"].as_str() != Some(slh_pk_hex) {
        return fail(checks, "Chaos Blue SLH-DSA signer mismatch".into());
    }
    let pk_arr: [u8; slh_dsa_shake_256f::PK_LEN] = match hex::decode(slh_pk_hex).ok().and_then(|v| v.try_into().ok()) {
        Some(a) => a,
        None => return fail(checks, "invalid SLH-DSA public key length".into()),
    };
    let aoi_slh_fp = short_sha3_fp(&pk_arr);
    if aoi_slh_fp != PIN_AOI_SLHDSA_FP {
        let msg = format!("Chaos Blue SLH-DSA-SHAKE-256f signing key pin mismatch ({aoi_slh_fp} != {PIN_AOI_SLHDSA_FP})");
        checks.push(CheckRow { label: "Chaos Blue SLH-DSA Key Pin".into(), ok: false, detail: msg.clone() });
        return fail(checks, msg);
    }
    let sig_arr: [u8; slh_dsa_shake_256f::SIG_LEN] = match hex::decode(slh_sig_hex).ok().and_then(|v| v.try_into().ok()) {
        Some(a) => a,
        None => return fail(checks, "invalid SLH-DSA signature length".into()),
    };
    let slh_pk = match slh_dsa_shake_256f::PublicKey::try_from_bytes(pk_arr) {
        Ok(k) => k,
        Err(_) => return fail(checks, "invalid SLH-DSA public key".into()),
    };
    if !slh_pk.verify(aoi_bundle.signed_json.as_bytes(), &sig_arr, SLH_CTX) {
        checks.push(CheckRow {
            label: "Chaos Blue SLH-DSA-SHAKE-256f".into(),
            ok: false,
            detail: "hash-based signature verification failed".into(),
        });
        return fail(checks, "Chaos Blue SLH-DSA-SHAKE-256f verification failed".into());
    }
    let aoi_id = aoi_rec["id"].as_str().unwrap_or("").to_string();
    let aoi_kem_raw = match hex::decode(aoi_rec["kem_public_hex"].as_str().unwrap_or("")) {
        Ok(b) => b,
        Err(_) => return fail(checks, "invalid Chaos Blue KEM public hex".into()),
    };
    let aoi_kem_fp = short_sha3_fp(&aoi_kem_raw);
    if aoi_id != PIN_AOI_BUNDLE_ID || aoi_kem_fp != PIN_AOI_KEM_FP {
        let msg = format!("Chaos Blue root pin mismatch (id={aoi_id}, kem={aoi_kem_fp})");
        checks.push(CheckRow { label: "Chaos Blue Pinned Identity".into(), ok: false, detail: msg.clone() });
        return fail(checks, msg);
    }
    checks.push(CheckRow {
        label: "Chaos Blue Root Certificate".into(),
        ok: true,
        detail: format!("ML-DSA-87 ({aoi_mldsa_fp}) + SLH-DSA-SHAKE-256f ({aoi_slh_fp}) verified & pinned"),
    });

    // 2. Verify Shiori ML-DSA-87 website manifest
    let man_bytes = match B64.decode(input.manifest_b64.trim()) {
        Ok(b) => b,
        Err(e) => return fail(checks, format!("decode spectre-manifest.json: {e}")),
    };
    let man_bundle: SpectreSignedBundle = match serde_json::from_slice(&man_bytes) {
        Ok(b) => b,
        Err(e) => return fail(checks, format!("parse spectre-manifest.json: {e}")),
    };
    if man_bundle.format != "spectre-site-manifest-v1" {
        return fail(checks, format!("unexpected manifest format {}", man_bundle.format));
    }
    let shiori_pk_raw = match verify_mldsa87(
        &man_bundle.signer_public_hex,
        man_bundle.signed_json.as_bytes(),
        &man_bundle.signature_hex,
    ) {
        Ok(pk) => pk,
        Err(e) => {
            checks.push(CheckRow { label: "Shiori ML-DSA-87".into(), ok: false, detail: e.clone() });
            return fail(checks, e);
        }
    };
    let shiori_fp = short_sha3_fp(&shiori_pk_raw);
    if shiori_fp != PIN_SHIORI_MLDSA87_FP {
        let msg = format!("Shiori pin mismatch ({shiori_fp} != {PIN_SHIORI_MLDSA87_FP})");
        checks.push(CheckRow { label: "Shiori Pinned Identity".into(), ok: false, detail: msg.clone() });
        return fail(checks, msg);
    }
    let rec: SpectreManifestRecord = match serde_json::from_str(&man_bundle.signed_json) {
        Ok(r) => r,
        Err(e) => return fail(checks, format!("parse manifest signed_json: {e}")),
    };
    if rec.site != EXPECTED_SITE {
        return fail(checks, format!("unexpected manifest site {}", rec.site));
    }
    if rec.signer_public_hex != man_bundle.signer_public_hex
        || rec.signer_fingerprint != shiori_fp
        || rec.aoi_kem_fingerprint != PIN_AOI_KEM_FP
    {
        return fail(checks, "manifest identity binding mismatch".into());
    }
    for req in REQUIRED_FILES {
        if !rec.files.contains_key(*req) {
            let msg = format!("manifest missing required entry: {req}");
            checks.push(CheckRow { label: "Required Manifest Entries".into(), ok: false, detail: msg.clone() });
            return fail(checks, msg);
        }
    }
    checks.push(CheckRow {
        label: "Site Manifest".into(),
        ok: true,
        detail: format!("ML-DSA-87 verified & pinned ({shiori_fp})"),
    });

    // 3. SHA3-512 verify every listed live site file
    let mut verified_count = 0usize;
    let total_count = rec.files.len();
    let mut any_file_fail = false;
    for (rel, expected) in &rec.files {
        if rel.starts_with('/') || rel.contains("..") {
            any_file_fail = true;
            checks.push(CheckRow {
                label: rel.clone(),
                ok: false,
                detail: "unsafe manifest path".into(),
            });
            continue;
        }
        let raw_bytes = if rel == ".well-known/aoi-key.json" {
            Some(aoi_bytes.clone())
        } else {
            input
                .files_b64
                .get(rel)
                .and_then(|s| B64.decode(s.trim()).ok())
        };
        let Some(body) = raw_bytes else {
            any_file_fail = true;
            checks.push(CheckRow {
                label: rel.clone(),
                ok: false,
                detail: "file missing from fetch".into(),
            });
            continue;
        };
        if body.len() as u64 != expected.size {
            any_file_fail = true;
            checks.push(CheckRow {
                label: rel.clone(),
                ok: false,
                detail: format!("size mismatch (live={} B, signed={} B)", body.len(), expected.size),
            });
            continue;
        }
        let actual_hash = hex::encode(Sha3_512::digest(&body));
        if actual_hash != expected.sha3_512 {
            any_file_fail = true;
            checks.push(CheckRow {
                label: rel.clone(),
                ok: false,
                detail: "SHA3-512 hash mismatch".into(),
            });
            continue;
        }
        verified_count += 1;
        checks.push(CheckRow {
            label: rel.clone(),
            ok: true,
            detail: format!("{} bytes, SHA3-512 verified", body.len()),
        });
    }

    let all_ok = !any_file_fail && total_count > 0 && verified_count == total_count;
    VerifyReport {
        ok: all_ok,
        site: rec.site,
        signed_at: rec.created,
        security_level: rec.security_level,
        entropy_mode: rec.entropy_mode,
        shiori_fp,
        aoi_id,
        aoi_kem_fp,
        files_verified: verified_count,
        files_total: total_count,
        checks,
        error: if all_ok {
            None
        } else {
            Some("One or more live site files did not match the signed manifest.".into())
        },
    }
}

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let mut boxed = vec![0u8; len].into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    ptr
}

#[no_mangle]
pub extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let slice = std::ptr::slice_from_raw_parts_mut(ptr, len);
            let _ = Box::from_raw(slice);
        }
    }
}

/// Verifies a JSON-encoded VerifyInput at (ptr, len).
/// Returns packed u64: high 32 bits = output ptr, low 32 bits = output len.
#[no_mangle]
pub extern "C" fn verify_site_json(ptr: *const u8, len: usize) -> u64 {
    let input = unsafe { std::slice::from_raw_parts(ptr, len) };
    let report = run_verification(input);
    let mut out = serde_json::to_vec(&report)
        .unwrap_or_else(|_| b"{\"ok\":false}".to_vec())
        .into_boxed_slice();
    let out_len = out.len() as u64;
    let out_ptr = out.as_mut_ptr() as u64;
    std::mem::forget(out);
    (out_ptr << 32) | out_len
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips205::traits::KeyGen as SlhKeyGen;
    use ml_dsa::{Keypair, MlDsa87, SigningKey};

    #[test]
    fn rejects_forged_aoi_cert_with_attacker_signing_keys() {
        // Generate an attacker's own ML-DSA-87 and SLH-DSA-SHAKE-256f keypairs
        let attacker_mldsa = SigningKey::<MlDsa87>::from_seed(&[0x5Au8; 32].into());
        let attacker_mldsa_pk_hex = hex::encode(attacker_mldsa.verifying_key().encode().as_slice());

        let (attacker_slh_pk, _attacker_slh_sk) =
            slh_dsa_shake_256f::KG::keygen_from_seed(&[0x11u8; 32], &[0x22u8; 32], &[0x33u8; 32]);
        let attacker_slh_pk_hex = hex::encode(attacker_slh_pk.into_bytes());

        // Copy the real pinned bundle id into a forged signed_json
        let forged_signed_json = serde_json::json!({
            "id": PIN_AOI_BUNDLE_ID,
            "signer_public_hex": attacker_mldsa_pk_hex,
            "slh_dsa_public_hex": attacker_slh_pk_hex,
            "kem_public_hex": "00".repeat(1568),
        })
        .to_string();

        // Genuinely sign the forged record with the attacker's ML-DSA-87 key
        let mldsa_sig = attacker_mldsa
            .expanded_key()
            .sign_deterministic(forged_signed_json.as_bytes(), &[])
            .expect("attacker ML-DSA sign");

        let forged_bundle = serde_json::json!({
            "format": "aoi-public-v2",
            "signed_json": forged_signed_json,
            "signature_hex": hex::encode(mldsa_sig.encode().as_slice()),
            "signer_public_hex": attacker_mldsa_pk_hex,
            "slh_dsa_public_hex": attacker_slh_pk_hex,
            "slh_dsa_signature_hex": "00".repeat(slh_dsa_shake_256f::SIG_LEN),
        });
        let input = serde_json::json!({
            "aoi_key_b64": B64.encode(forged_bundle.to_string().as_bytes()),
            "manifest_b64": B64.encode(b"{}"),
            "files_b64": {},
        });
        let report = run_verification(input.to_string().as_bytes());
        assert!(!report.ok, "forged Aoi certificate signed by attacker keys must be rejected");
        let err = report.error.unwrap_or_default();
        assert!(
            err.contains("ML-DSA-87 signing key pin mismatch"),
            "expected ML-DSA-87 signing key pin mismatch, got: {err}"
        );
    }

    #[test]
    fn required_files_include_index_and_aoi_key() {
        assert!(REQUIRED_FILES.contains(&"index.html"));
        assert!(REQUIRED_FILES.contains(&".well-known/aoi-key.json"));
    }
}
