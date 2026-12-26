// Qodora Cyber Defense Lab - Rust fast file analyzer (std only, no crates)
// Usage: cargo run --release -- <file>
// Computes Shannon entropy, chi-square randomness, byte histogram peaks,
// and indicator-string hits. Defensive analysis only - never executes the file.
// Designed and developed by Shiboshree Roy.
use std::collections::HashMap;
use std::env;
use std::fs;

fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() { return 0.0; }
    let mut counts = [0usize; 256];
    for &b in data { counts[b as usize] += 1; }
    let n = data.len() as f64;
    counts.iter().filter(|&&c| c > 0)
        .map(|&c| { let p = c as f64 / n; -p * p.log2() })
        .sum()
}

fn chi_square(data: &[u8]) -> f64 {
    if data.is_empty() { return 0.0; }
    let mut counts = [0usize; 256];
    for &b in data { counts[b as usize] += 1; }
    let expected = data.len() as f64 / 256.0;
    counts.iter().map(|&c| (c as f64 - expected).powi(2) / expected).sum()
}

fn main() {
    let path = env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: qodora-rust-analyzer <file>");
        std::process::exit(2);
    });
    let data = fs::read(&path).unwrap_or_else(|e| {
        eprintln!("cannot read {}: {}", path, e);
        std::process::exit(1);
    });
    let ent = entropy(&data);
    let chi = chi_square(&data);
    let lower: Vec<u8> = data.iter().map(|b| b.to_ascii_lowercase()).collect();
    let indicators = ["powershell -enc", "cmd.exe /c", "mimikatz", "rundll32",
                      "virtualalloc", "createremotethread"];
    let mut hits: Vec<&str> = Vec::new();
    for ind in indicators {
        if lower.windows(ind.len()).any(|w| w == ind.as_bytes()) { hits.push(ind); }
    }
    let mut hist: HashMap<u8, usize> = HashMap::new();
    for &b in &data { *hist.entry(b).or_insert(0) += 1; }
    let mut top: Vec<(u8, usize)> = hist.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1));
    let verdict = if ent > 7.5 && !hits.is_empty() {
        "suspicious - high entropy + indicators, do NOT run"
    } else if ent > 7.5 {
        "packed/encrypted-looking - verify source"
    } else if !hits.is_empty() {
        "indicator strings present - review manually"
    } else {
        "no obvious indicators (not a guarantee of safety)"
    };
    println!("{{");
    println!("  \"engine\": \"rust\",");
    println!("  \"file\": {:?},", path);
    println!("  \"size_bytes\": {},", data.len());
    println!("  \"entropy\": {:.3},", ent);
    println!("  \"chi_square\": {:.1},", chi);
    println!("  \"top_bytes\": {:?},", top.iter().take(5).collect::<Vec<_>>());
    println!("  \"indicator_strings\": {:?},", hits);
    println!("  \"verdict\": {:?}", verdict);
    println!("}}");
}
