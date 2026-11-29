use rcgen::{CertificateParams, KeyPair};
use std::path::PathBuf;
use std::process::Command;
use time::{Duration, OffsetDateTime};

fn cert_file(name: &str, from_days: i64, to_days: i64) -> PathBuf {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    params.not_before = now + Duration::days(from_days);
    params.not_after = now + Duration::days(to_days);
    let cert = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("certpeek-{}-{name}.pem", std::process::id()));
    std::fs::write(&path, cert.pem()).unwrap();
    path
}

fn run(args: &[&std::ffi::OsStr]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_certpeek"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

#[test]
fn exit_codes_follow_certificate_status() {
    let valid = cert_file("valid", -1, 90);
    let expired = cert_file("expired", -90, -1);
    let garbage = std::env::temp_dir().join(format!("certpeek-{}-garbage.pem", std::process::id()));
    std::fs::write(
        &garbage,
        "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    let (code, out) = run(&[valid.as_os_str()]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(": OK ("));

    let (code, out) = run(&[valid.as_os_str(), expired.as_os_str()]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(": EXPIRED ("));

    let (code, _) = run(&[garbage.as_os_str()]);
    assert_eq!(code, 2);

    let (code, out) = run(&["--json".as_ref(), valid.as_os_str()]);
    assert_eq!(code, 0);
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json[0]["certificate"]["status"], "ok");
    assert_eq!(json[0]["certificate"]["sans"][0], "DNS:example.com");

    for p in [valid, expired, garbage] {
        std::fs::remove_file(p).unwrap();
    }
}
