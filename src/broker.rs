#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::{Remote, proxy, run_server};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{Remote, proxy, run_server};

fn endpoint_id(bytes: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    use std::fmt::Write as _;

    let hash = Sha1::digest(bytes);
    let mut id = String::with_capacity(hash.len() * 2);
    for byte in hash {
        write!(id, "{byte:02x}").expect("writing to a String cannot fail");
    }
    id
}

#[cfg(test)]
mod tests {
    #[test]
    fn endpoint_id_preserves_existing_lowercase_sha1_format() {
        assert_eq!(
            super::endpoint_id(b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }
}
