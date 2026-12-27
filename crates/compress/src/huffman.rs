//! Short codes for what comes often (Huffman 1952), with a limit for the longest.

/// No alphabet here has more symbols.
pub const MOST: usize = 288;

/// Finds the best length of a code for each symbol, given how often it comes. A symbol that never comes gets 0. The lengths fill the
/// whole room of codes, except when there is only one.
#[inline(never)]
pub fn lengths(counts: &[u32], longest: usize, lengths: &mut [u8]) {
    lengths.fill(0);
    let (mut leaves, mut used) = ([0u32; MOST], 0);
    for (symbol, &count) in counts.iter().enumerate() {
        if count > 0 {
            leaves[used] = count << 9 | symbol as u32;
            used += 1;
        }
    }
    let leaves = &mut leaves[..used];
    if used < 2 {
        leaves.iter().for_each(|leaf| lengths[(leaf % 512) as usize] = 1);
        return;
    }
    leaves.sort_unstable();

    // The two that come least often become one, again and again. Those that were made come in order too, so there is nothing to sort.
    let (mut weights, mut parents) = ([u32::MAX; MOST], [0u16; MOST]);
    let (mut leaf, mut node) = (0, 0);
    let root = used - 2;
    for new in 0..=root {
        let mut weight = 0;
        for _ in 0..2 {
            let next = leaves.get(leaf).map_or(u32::MAX, |leaf| leaf >> 9);
            if next <= weights[node] {
                (weight, leaf) = (weight + next, leaf + 1);
            } else {
                weight += weights[node];
                parents[node] = new as u16;
                node += 1;
            }
        }
        weights[new] = weight;
    }

    // From the root down, each of them takes one code and gives two that are longer by one. Where that would be too long, a shorter
    // code is given up for it.
    let (mut depths, mut many) = ([0u8; MOST], [0u16; 16]);
    many[1] = 2;
    for node in (0..root).rev() {
        let depth = depths[usize::from(parents[node])] + 1;
        depths[node] = depth;
        let mut depth = usize::from(depth).min(longest - 1);
        while many[depth] == 0 {
            depth -= 1;
        }
        many[depth] -= 1;
        many[depth + 1] += 2;
    }
    let mut leaves = leaves.iter();
    for length in (1..=longest).rev() {
        for leaf in leaves.by_ref().take(many[length].into()) {
            lengths[(leaf % 512) as usize] = length as u8;
        }
    }
}

/// The code for each symbol, with its first bit lowest.
pub fn codes(lengths: &[u8], mut each: impl FnMut(usize, u16)) {
    let mut many = [0u16; 16];
    lengths.iter().for_each(|&length| many[usize::from(length % 16)] += 1);
    many[0] = 0;
    let (mut next, mut code) = ([0u16; 16], 0);
    for length in 1..16 {
        code = (code + many[length - 1]) << 1;
        next[length] = code;
    }
    for (symbol, &length) in lengths.iter().enumerate() {
        if length > 0 {
            let next = &mut next[usize::from(length % 16)];
            each(symbol, next.reverse_bits() >> (16 - length));
            *next += 1;
        }
    }
}
