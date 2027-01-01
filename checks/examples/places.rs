//! Is never built. Each line that a rule has to find ends with its name, and it may find no other.
fn by_hand(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(b"x-shop");
    out.extend_from_slice(b": "); // header-line-by-hand
    out.extend_from_slice(value);
}

fn in_one_row(name: &[u8], value: &[u8]) -> Vec<u8> {
    [name, b": ", value, b"\r\n"].concat() // header-line-by-hand
}

fn with_write_field(out: &mut Vec<u8>, value: &[u8]) {
    write_field(b"x-shop", value, out);
}

fn as_large_as_told(text: &str) -> Vec<u8> {
    let size = text.parse::<usize>().unwrap_or(0);
    Vec::with_capacity(size) // memory-for-a-foreign-number
}

fn room_for_four_bytes(bytes: [u8; 4], out: &mut Vec<u8>) {
    let size = u32::from_be_bytes(bytes);
    out.resize(size as usize, 0); // memory-for-a-foreign-number
}

fn with_a_limit(text: &str) -> Vec<u8> {
    let size = text.parse::<usize>().unwrap_or(0).min(4096);
    Vec::with_capacity(size)
}

fn as_long_as_the_text(text: &str) -> Vec<u8> {
    let wanted = text.parse::<usize>().unwrap_or(0);
    keep(wanted);
    Vec::with_capacity(text.len())
}

fn of_any_folder(path: &str) -> io::Result<File> {
    File::open(path) // file-opened-for-a-request
}

fn of_the_site(site: &Folder, path: &str) -> io::Result<File> {
    links::open(site, path)
}
