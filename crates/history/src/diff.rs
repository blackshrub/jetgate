//! The difference between two texts, in the form of `diff -u`.
use std::fmt::Write;

/// Lines around a change.
const AROUND: usize = 3;
/// Texts with more changed lines than this are shown as replaced, because the search would take too long.
const MOST: usize = 1_000;

pub fn unified(old: &[u8], new: &[u8], names: (&str, &str), all: &mut String) {
    let (a, b): (Vec<_>, Vec<_>) = (old.split_inclusive(|&s| s == b'\n').collect(), new.split_inclusive(|&s| s == b'\n').collect());
    let (gone, came) = compare(&a, &b);
    // Every line with its sign, and how many lines of both texts stand before it.
    let (mut lines, mut i, mut j) = (Vec::new(), 0, 0);
    while i < a.len() || j < b.len() {
        let is_gone = gone.get(i) == Some(&true);
        let is_new = !is_gone && came.get(j) == Some(&true);
        lines.push(if is_gone {
            ('-', a[i], i, j)
        } else if is_new {
            ('+', b[j], i, j)
        } else {
            (' ', a[i], i, j)
        });
        i += usize::from(!is_new);
        j += usize::from(!is_gone);
    }
    let changed: Vec<_> = (0..lines.len()).filter(|&at| lines[at].0 != ' ').collect();
    if changed.is_empty() {
        return;
    }
    _ = writeln!(all, "--- {}\n+++ {}", names.0, names.1);
    for near in changed.chunk_by(|one, next| next - one <= 2 * AROUND + 1) {
        let hunk = &lines[near[0].saturating_sub(AROUND)..(near[near.len() - 1] + AROUND + 1).min(lines.len())];
        let count = |other| hunk.iter().filter(|line| line.0 != other).count();
        let range = |before: usize, count| match count {
            0 => format!("{before},0"),
            1 => format!("{}", before + 1),
            _ => format!("{},{count}", before + 1),
        };
        _ = writeln!(all, "@@ -{} +{} @@", range(hunk[0].2, count('+')), range(hunk[0].3, count('-')));
        for (sign, line, ..) in hunk {
            _ = write!(all, "{sign}{}", String::from_utf8_lossy(line));
            if !line.ends_with(b"\n") {
                all.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
}

/// Which lines of the first text are gone, and which ones of the second are new (Myers, 1986).
fn compare(a: &[&[u8]], b: &[&[u8]]) -> (Vec<bool>, Vec<bool>) {
    let start = a.iter().zip(b).take_while(|(one, other)| one == other).count();
    let same_end = a[start..].iter().rev().zip(b[start..].iter().rev()).take_while(|(one, other)| one == other).count();
    let (mut gone, mut came) = (vec![false; a.len()], vec![false; b.len()]);
    let (a_end, b_end) = (a.len() - same_end, b.len() - same_end);
    let marks = (&mut gone[start..a_end], &mut came[start..b_end]);
    if !search(&a[start..a_end], &b[start..b_end], marks.0, marks.1) {
        gone[start..a_end].fill(true);
        came[start..b_end].fill(true);
    }
    (gone, came)
}

fn search(a: &[&[u8]], b: &[&[u8]], gone: &mut [bool], came: &mut [bool]) -> bool {
    // Diagonal k is x - y. It stands at k + middle, which never becomes negative.
    let most = MOST.min(a.len() + b.len());
    let middle = most + 1;
    let mut far = vec![0_usize; 2 * middle + 1];
    let mut before: Vec<Vec<usize>> = Vec::new();
    let from_above = |far: &[usize], at: usize, low: usize, high: usize| at == low || (at != high && far[at - 1] < far[at + 1]);
    for round in 0..=most {
        before.push(far[middle - round - 1..=middle + round + 1].to_vec());
        let (low, high) = (middle - round, middle + round);
        for at in (low..=high).step_by(2) {
            let mut x = if from_above(&far, at, low, high) { far[at + 1] } else { far[at - 1] + 1 };
            while x < a.len() && x + middle - at < b.len() && a[x] == b[x + middle - at] {
                x += 1;
            }
            far[at] = x;
            if x < a.len() || x + middle - at < b.len() {
                continue;
            }
            let (mut x, mut y) = (a.len(), b.len());
            for round in (1..=round).rev() {
                let far = &before[round];
                let (middle, low, high) = (round + 1, 1, 2 * round + 1);
                let at = x + middle - y;
                if from_above(far, at, low, high) {
                    x = far[at + 1];
                    y = x + middle - (at + 1);
                    came[y] = true;
                } else {
                    x = far[at - 1];
                    y = x + middle - (at - 1);
                    gone[x] = true;
                }
            }
            return true;
        }
    }
    false
}
