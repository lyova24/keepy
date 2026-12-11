#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::{Remote, proxy, run_server};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{Remote, proxy, run_server};

use crate::diagnostics::{self, ServiceEvent};
use std::io::{self, BufRead, BufReader, Read, Write};
use zeroize::Zeroizing;

const MAX_FRAME: usize = 72 * 1024 * 1024;

fn read_frame(input: &mut impl BufRead) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    loop {
        let chunk = match input.fill_buf() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if chunk.is_empty() {
            break;
        }
        let count = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(chunk.len(), |i| i + 1);
        if bytes.len() + count > MAX_FRAME {
            return Err(io::ErrorKind::InvalidData.into());
        }
        bytes.extend_from_slice(&chunk[..count]);
        input.consume(count);
        if bytes.ends_with(b"\n") {
            break;
        }
    }
    Ok((!bytes.is_empty()).then_some(bytes))
}

fn read_response(input: &mut impl BufRead) -> io::Result<Zeroizing<Vec<u8>>> {
    read_frame(input)?
        .filter(|frame| frame.ends_with(b"\n"))
        .ok_or(io::ErrorKind::UnexpectedEof.into())
}

fn forward(
    mut input: impl BufRead,
    mut output: impl Write,
    remote: &mut BufReader<impl Read + Write>,
) -> io::Result<()> {
    while let Some(frame) = read_frame(&mut input)
        .inspect_err(|error| diagnostics::report_io(ServiceEvent::TransportClientRead, error))?
    {
        let stream = remote.get_mut();
        stream
            .write_all(&frame)
            .and_then(|()| {
                if frame.ends_with(b"\n") {
                    Ok(())
                } else {
                    stream.write_all(b"\n")
                }
            })
            .inspect_err(|error| {
                diagnostics::report_io(ServiceEvent::TransportBrokerWrite, error);
            })?;
        let response = read_response(remote).inspect_err(|error| {
            diagnostics::report_io(ServiceEvent::TransportBrokerRead, error);
        })?;
        output
            .write_all(&response)
            .and_then(|()| output.flush())
            .inspect_err(|error| {
                diagnostics::report_io(ServiceEvent::TransportClientWrite, error);
            })?;
    }
    Ok(())
}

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
    use super::*;

    #[test]
    fn endpoint_id_preserves_existing_lowercase_sha1_format() {
        assert_eq!(
            super::endpoint_id(b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn interrupted_transport_read_keeps_the_current_frame() {
        struct InterruptedFrame(usize);
        impl Read for InterruptedFrame {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => (&b"{"[..]).read(buf),
                    2 => Err(io::ErrorKind::Interrupted.into()),
                    3 => (&b"}\n"[..]).read(buf),
                    _ => Ok(0),
                }
            }
        }

        let mut input = BufReader::new(InterruptedFrame(0));
        assert_eq!(&*read_response(&mut input).unwrap(), b"{}\n");
        assert!(read_frame(&mut input).unwrap().is_none());
    }

    #[test]
    fn partial_response_is_a_broker_disconnect() {
        let error = read_response(&mut &b"{}"[..]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
