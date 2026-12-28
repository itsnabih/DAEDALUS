//! Lightweight Markov text generator.

use std::collections::HashMap;
use std::sync::OnceLock;

use rand::Rng;

const CORPUS: &str = "the archive describes how the regional office prepared the annual report \
and how the committee reviewed the original records before the final version was published . \
the committee asked the regional office to compare the original figures with the revised \
figures and to describe the difference in the annual report . each department keeps a copy of \
the records and the archive keeps the original version . the revised report explains the \
schedule of the project and the project office explains the budget of each department . before \
the schedule was published the project team collected notes from the regional office and from \
each partner . the notes describe the method and the method was reviewed by the committee . a \
partner may request a copy of the report and the archive will publish the request with the \
revised schedule . the budget was compared with the figures of the previous year and the \
difference was small . the team prepared a summary of the method and the summary was added to \
the archive";

fn chain() -> &'static HashMap<&'static str, Vec<&'static str>> {
    static CHAIN: OnceLock<HashMap<&'static str, Vec<&'static str>>> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let words: Vec<&str> = CORPUS.split_whitespace().collect();
        let mut chain: HashMap<&str, Vec<&str>> = HashMap::new();
        for pair in words.windows(2) {
            chain.entry(pair[0]).or_default().push(pair[1]);
        }
        chain
    })
}

/// One capitalized sentence of at most `max_words` words.
pub fn sentence(rng: &mut impl Rng, max_words: usize) -> String {
    let chain = chain();
    let mut out = String::new();
    let mut word = ".";
    for _ in 0..max_words {
        // Every word but the last has a successor; restart there.
        let next = chain.get(word).unwrap_or(&chain["."]);
        word = next[rng.gen_range(0..next.len())];
        if word == "." {
            break;
        }
        if out.is_empty() {
            out.push_str(&word[..1].to_ascii_uppercase());
            out.push_str(&word[1..]);
        } else {
            out.push(' ');
            out.push_str(word);
        }
    }
    out.push('.');
    out
}

/// Two or three hyphenated words for URLs.
pub fn slug_words(rng: &mut impl Rng) -> String {
    const NOUNS: &[&str] = &[
        "annual", "report", "budget", "review", "regional", "summary", "project", "schedule",
        "records", "partner", "method", "figures", "archive", "notes",
    ];
    let count = rng.gen_range(2..=3);
    let picked: Vec<&str> = (0..count)
        .map(|_| NOUNS[rng.gen_range(0..NOUNS.len())])
        .collect();
    picked.join("-")
}
