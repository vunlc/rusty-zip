//! Differential tests: every registered hash vs `reference/7zz h -scrc<NAME>`.

use sz_hash::{all_hashes, digest_to_string};
use sz_testutil::{reference_7zz, run_7zz, small_corpus};

#[test]
fn hashes_match_7zz() {
    if reference_7zz().is_none() {
        eprintln!("reference 7zz not found; skipping");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let corpus = small_corpus();
    let mut names = Vec::new();
    for (i, (n, d)) in corpus.iter().enumerate() {
        let name = format!("f{i:02}_{n}.bin");
        std::fs::write(dir.path().join(&name), d).unwrap();
        names.push(name);
    }
    for info in all_hashes() {
        let arg = format!("-scrc{}", info.name);
        let mut args = vec!["h", "-ba", arg.as_str()];
        args.extend(names.iter().map(|s| s.as_str()));
        let out = run_7zz(&args, Some(dir.path()));
        let mut seen = 0;
        for line in out.lines() {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() < 3 {
                continue;
            }
            let (digest, name) = (toks[0], toks[toks.len() - 1]);
            let idx = names.iter().position(|n| n == name).unwrap_or_else(|| panic!("unknown line {line}"));
            let data = &corpus[idx].1;
            // one-shot
            let mut h = (info.create)();
            h.update(data);
            let ours = digest_to_string(&h.finalize());
            assert_eq!(ours, digest, "{} one-shot {}", info.name, name);
            assert_eq!(h.digest_size(), info.digest_size as usize);
            // irregular chunking (exercises buffering paths), reusing the reset hasher
            let mut step = 1usize;
            let mut pos = 0;
            while pos < data.len() {
                let n = step.min(data.len() - pos);
                h.update(&data[pos..pos + n]);
                pos += n;
                step = step * 3 + 1;
                if step > 70_000 {
                    step = 5;
                }
            }
            assert_eq!(digest_to_string(&h.finalize()), digest, "{} chunked {}", info.name, name);
            seen += 1;
        }
        assert_eq!(seen, names.len(), "{}: 7zz output had {seen} lines\n{out}", info.name);
    }
}
