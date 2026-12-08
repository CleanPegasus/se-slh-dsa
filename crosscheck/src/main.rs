//! Independent checks for se-slh-dsa, using two unrelated Rust FIPS 205
//! implementations: RustCrypto `slh-dsa` and integritychain `fips205`.
//!
//!   crosscheck refsig <param> <sk_seed> <sk_prf> <pk_seed> <msg hex>
//!       Standard FIPS 205 key generation and deterministic signing with
//!       `slh-dsa`. Prints "pk <hex>" and "sig <hex>".
//!   crosscheck verify <param> <pk hex> <message file> <signature file> [context hex]
//!       Verifies with both crates. Exit code 0 only if both accept.

use std::process::exit;

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(2)
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|_| die("bad hex"))
}

fn refsig<P: slh_dsa::ParameterSet>(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8], msg: &[u8]) {
    use slh_dsa::signature::{Keypair, Signer};
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    let sig = sk.try_sign(msg).unwrap_or_else(|_| die("sign failed"));
    println!("pk {}", hex::encode(sk.verifying_key().to_vec()));
    println!("sig {}", hex::encode(sig.to_vec()));
}

fn verify_rustcrypto<P: slh_dsa::ParameterSet>(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(pk) else { return false };
    let Ok(sig) = slh_dsa::Signature::<P>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

macro_rules! verify_fips205 {
    ($m:ident, $pk:expr, $msg:expr, $sig:expr, $ctx:expr) => {{
        use fips205::traits::{SerDes, Verifier};
        use fips205::$m as p;
        let pk: Result<[u8; p::PK_LEN], _> = $pk.try_into();
        let sig: Result<[u8; p::SIG_LEN], _> = $sig.try_into();
        match (pk, sig) {
            (Ok(pk), Ok(sig)) => match p::PublicKey::try_from_bytes(pk) {
                Ok(pk) => pk.verify($msg, &sig, $ctx),
                Err(_) => false,
            },
            _ => false,
        }
    }};
}

macro_rules! dispatch {
    ($name:expr, $f:ident, $($arg:expr),*) => {
        match $name {
            "SLH-DSA-SHA2-128s" => $f::<slh_dsa::Sha2_128s>($($arg),*),
            "SLH-DSA-SHA2-128f" => $f::<slh_dsa::Sha2_128f>($($arg),*),
            "SLH-DSA-SHA2-192s" => $f::<slh_dsa::Sha2_192s>($($arg),*),
            "SLH-DSA-SHA2-192f" => $f::<slh_dsa::Sha2_192f>($($arg),*),
            "SLH-DSA-SHA2-256s" => $f::<slh_dsa::Sha2_256s>($($arg),*),
            "SLH-DSA-SHA2-256f" => $f::<slh_dsa::Sha2_256f>($($arg),*),
            _ => die("unknown parameter set"),
        }
    };
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("refsig") if a.len() == 7 => {
            let (sk_seed, sk_prf, pk_seed, msg) = (unhex(&a[3]), unhex(&a[4]), unhex(&a[5]), unhex(&a[6]));
            dispatch!(a[2].as_str(), refsig, &sk_seed, &sk_prf, &pk_seed, &msg)
        }
        Some("verify") if a.len() == 6 || a.len() == 7 => {
            let pk = unhex(&a[3]);
            let msg = std::fs::read(&a[4]).unwrap_or_else(|_| die("cannot read message"));
            let sig = std::fs::read(&a[5]).unwrap_or_else(|_| die("cannot read signature"));
            let ctx = a.get(6).map(|s| unhex(s)).unwrap_or_default();
            let rc = dispatch!(a[2].as_str(), verify_rustcrypto, &pk, &msg, &sig, &ctx);
            let (pk, msg, sig, ctx) = (pk.as_slice(), msg.as_slice(), sig.as_slice(), ctx.as_slice());
            let f = match a[2].as_str() {
                "SLH-DSA-SHA2-128s" => verify_fips205!(slh_dsa_sha2_128s, pk, msg, sig, ctx),
                "SLH-DSA-SHA2-128f" => verify_fips205!(slh_dsa_sha2_128f, pk, msg, sig, ctx),
                "SLH-DSA-SHA2-192s" => verify_fips205!(slh_dsa_sha2_192s, pk, msg, sig, ctx),
                "SLH-DSA-SHA2-192f" => verify_fips205!(slh_dsa_sha2_192f, pk, msg, sig, ctx),
                "SLH-DSA-SHA2-256s" => verify_fips205!(slh_dsa_sha2_256s, pk, msg, sig, ctx),
                "SLH-DSA-SHA2-256f" => verify_fips205!(slh_dsa_sha2_256f, pk, msg, sig, ctx),
                _ => die("unknown parameter set"),
            };
            println!("slh-dsa 0.2.0: {}", if rc { "valid" } else { "INVALID" });
            println!("fips205 0.5.0: {}", if f { "valid" } else { "INVALID" });
            exit(if rc && f { 0 } else { 1 })
        }
        _ => die("usage: crosscheck refsig|verify ..."),
    }
}
