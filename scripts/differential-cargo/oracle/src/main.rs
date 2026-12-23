// Reads [[req, [versions...]], ...] as JSON on stdin; prints, per case, whether the requirement parses and which of
// the versions (those that parse) it matches, as JSON: [[valid, [matches or null per version]], ...].
use std::io::Read;

fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    let cases: Vec<(String, Vec<String>)> = serde_json::from_str(&input).unwrap();
    let mut out = Vec::new();
    for (req, versions) in cases {
        let parsed = semver::VersionReq::parse(&req);
        let results: Vec<serde_json::Value> = versions
            .iter()
            .map(|v| match (semver::Version::parse(v), &parsed) {
                (Ok(v), Ok(r)) => serde_json::Value::Bool(r.matches(&v)),
                (Ok(_), Err(_)) => serde_json::Value::String("valid".into()),
                (Err(_), _) => serde_json::Value::Null,
            })
            .collect();
        out.push(serde_json::json!([parsed.is_ok(), results]));
    }
    println!("{}", serde_json::to_string(&out).unwrap());
}
