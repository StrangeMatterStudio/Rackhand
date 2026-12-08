use std::path::PathBuf;
use std::sync::Arc;

use rackhand_store::Db;

use super::*;
use crate::vault::master_key::MasterKey;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rackhand-tls-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn vault(dir: &std::path::Path) -> Vault {
    let db = Arc::new(Db::open(&dir.join("hub.db")).unwrap());
    Vault::new(MasterKey::from_bytes([7u8; 32]), db)
}

fn issued_for(cert_pem: &str, host: &str) -> bool {
    covers(cert_pem, host).is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn self_signed_certificate_follows_the_names() {
    let dir = temp("names");
    let vault = vault(&dir);
    let (first, _) = load_or_create(&vault, &["localhost".to_string()]).await.unwrap();
    assert!(issued_for(&first, "localhost"));
    let (same, _) = load_or_create(&vault, &["localhost".to_string()]).await.unwrap();
    assert_eq!(first, same, "the same names keep the certificate the browsers already accepted");
    let names = vec!["rackhand.home.example".to_string(), "localhost".to_string()];
    let (renamed, key) = load_or_create(&vault, &names).await.unwrap();
    assert_ne!(first, renamed, "new names make a new certificate");
    assert!(issued_for(&renamed, "rackhand.home.example") && issued_for(&renamed, "localhost"));
    server_config(&renamed, &key).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_kept_without_its_names_is_made_again_once() {
    // A hub from before this change kept the certificate but not the names it was made for.
    let dir = temp("old");
    let vault = vault(&dir);
    let (old_cert, old_key) = generate(&["localhost".to_string()]).unwrap();
    vault.put(CERT, &Secret::from(old_cert.as_str())).await.unwrap();
    vault.put(KEY, &Secret::from(old_key.as_str())).await.unwrap();
    let names = vec!["rackhand.home.example".to_string()];
    let (cert, _) = load_or_create(&vault, &names).await.unwrap();
    assert!(issued_for(&cert, "rackhand.home.example"), "made for the configured names");
    let (again, _) = load_or_create(&vault, &names).await.unwrap();
    assert_eq!(cert, again, "and kept from then on");
}

#[test]
fn a_provided_certificate_is_used_when_it_names_the_host() {
    let dir = temp("provided");
    let (cert, key) = generate(&["rackhand.home.example".to_string()]).unwrap();
    let (cert_path, key_path) = (dir.join("dashboard.crt"), dir.join("dashboard.key"));
    std::fs::write(&cert_path, &cert).unwrap();
    std::fs::write(&key_path, &key).unwrap();
    let (read_cert, read_key) = provided(&cert_path, &key_path, Some("rackhand.home.example")).unwrap();
    assert_eq!((read_cert.as_str(), read_key.as_str()), (cert.as_str(), key.as_str()));
    provided(&cert_path, &key_path, None).unwrap();
    let err = provided(&cert_path, &key_path, Some("other.home.example")).unwrap_err().to_string();
    assert!(err.contains("other.home.example"), "{err}");
}

#[test]
fn a_provided_certificate_must_match_its_key_and_exist() {
    let dir = temp("mismatch");
    let (cert, _) = generate(&["rackhand.home.example".to_string()]).unwrap();
    let (_, other_key) = generate(&["rackhand.home.example".to_string()]).unwrap();
    let (cert_path, key_path) = (dir.join("dashboard.crt"), dir.join("dashboard.key"));
    std::fs::write(&cert_path, &cert).unwrap();
    std::fs::write(&key_path, &other_key).unwrap();
    assert!(provided(&cert_path, &key_path, None).is_err(), "a key from another certificate is refused");
    let missing = dir.join("missing.crt");
    let err = provided(&missing, &key_path, None).unwrap_err().to_string();
    assert!(err.contains(&missing.display().to_string()), "the error names the file: {err}");
}
