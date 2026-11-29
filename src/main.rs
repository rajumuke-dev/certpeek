use certpeek::{inspect, split_certs, Report, Status};
use clap::Parser;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

/// Inspect X.509 certificates and fail when any is expired, not yet valid, or expiring soon.
///
/// Exit codes: 0 all certificates OK, 1 at least one needs attention, 2 input could not be read or parsed.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// PEM or DER files (PEM bundles allowed); reads stdin when none or "-" is given
    files: Vec<PathBuf>,
    /// Flag certificates that expire within this many days
    #[arg(long, default_value_t = 30)]
    warn_days: i64,
    /// Print JSON instead of text
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let files = if args.files.is_empty() {
        vec![PathBuf::from("-")]
    } else {
        args.files
    };

    let mut reports = Vec::new();
    let mut unreadable = false;
    for path in &files {
        let result = read(path)
            .and_then(|bytes| split_certs(&bytes))
            .and_then(|ders| {
                ders.iter()
                    .map(|der| inspect(der, now, args.warn_days))
                    .collect::<Result<Vec<_>, _>>()
            });
        match result {
            Ok(found) => reports.extend(found.into_iter().map(|r| (path.display().to_string(), r))),
            Err(e) => {
                eprintln!("certpeek: {}: {e}", path.display());
                unreadable = true;
            }
        }
    }

    if args.json {
        let out: Vec<_> = reports
            .iter()
            .map(|(file, cert)| serde_json::json!({ "file": file, "certificate": cert }))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&out).expect("reports serialize")
        );
    } else {
        reports.iter().for_each(|(file, r)| print_text(file, r));
    }

    if unreadable {
        ExitCode::from(2)
    } else if reports.iter().any(|(_, r)| r.status != Status::Ok) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    if path.as_os_str() == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        return Ok(buf);
    }
    std::fs::read(path).map_err(|e| e.to_string())
}

fn print_text(file: &str, r: &Report) {
    let status = match r.status {
        Status::Ok => "OK",
        Status::Expiring => "EXPIRING",
        Status::Expired => "EXPIRED",
        Status::NotYetValid => "NOT YET VALID",
    };
    println!("{file}: {status} ({} days left)", r.days_left);
    println!("  subject:  {}", r.subject);
    println!("  issuer:   {}", r.issuer);
    println!("  valid:    {} -> {}", r.not_before, r.not_after);
    println!("  key:      {}", r.key);
    println!("  ca:       {}", if r.is_ca { "yes" } else { "no" });
    if !r.sans.is_empty() {
        println!("  sans:     {}", r.sans.join(", "));
    }
    println!("  serial:   {}", r.serial);
    println!("  sha256:   {}", r.sha256);
}
