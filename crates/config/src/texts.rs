//! Lists of texts. The program lies at a random address, so every reference in a table is written when it starts, and each server has that
//! memory for itself. A list that is one long text costs nothing until somebody reads it.

/// Whether one of these words is this one.
pub fn is_in(list: &str, name: &str) -> bool {
    list.split_ascii_whitespace().any(|one| one == name)
}

/// The first word of each line, and what stands behind it.
pub fn pairs(list: &str) -> impl Iterator<Item = (&str, &str)> {
    list.lines().filter_map(|line| line.split_once(' '))
}

/// What stands behind this word.
pub fn behind<'l>(list: &'l str, name: &str) -> Option<&'l str> {
    pairs(list).find(|(known, _)| *known == name).map(|(_, text)| text)
}
