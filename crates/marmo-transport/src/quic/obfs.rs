//! Hysteria2 Salamander UDP obfuscation (ADR-0051).
//!
//! Each datagram is `[8-byte salt][payload XOR BLAKE2b-256(PSK || salt)]`.
//! The layer is obfuscation, not encryption or authentication; TLS remains the
//! confidentiality and identity boundary.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const SALT_LEN: usize = 8;
pub(crate) const MIN_PSK_LEN: usize = 4;
pub(crate) const MAX_PSK_LEN: usize = 1024;
pub(crate) const MAX_DATAGRAM: usize = 65_535;
/// QUIC-visible UDP payload when the 8-byte salt is outside the packet.
pub(crate) const MAX_QUIC_PAYLOAD: u16 = 1464;
/// Hard cap on one GSO/GRO batch.
pub(crate) const MAX_SEGMENTS: usize = 64;
/// Fixed send/receive buffer for a maximum batch.
pub(crate) const MAX_BUFFER: usize = MAX_SEGMENTS * (MAX_QUIC_PAYLOAD as usize + SALT_LEN);

const KEY_LEN: usize = 32;

/// Optional Hysteria2 packet obfuscation for a QUIC endpoint.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum ObfsOptions<'a> {
    /// Salamander packet obfuscation with a pre-shared key.
    Salamander {
        /// Raw pre-shared key, 4–1024 bytes.
        password: &'a [u8],
    },
}

impl fmt::Debug for ObfsOptions<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObfsOptions")
            .field("kind", &"salamander")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Why a Salamander obfuscator could not be built.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ObfsError {
    /// The PSK is outside the bounded accepted range.
    #[error("Salamander password must be between 4 and 1024 bytes")]
    InvalidPassword,
}

const SALT_BUFFER: usize = 4096;

/// The Salamander key/salt packet wrapper.
pub(crate) struct Salamander {
    psk: Zeroizing<Vec<u8>>,
    salts: Mutex<SaltBuffer>,
}

struct SaltBuffer {
    bytes: [u8; SALT_BUFFER],
    offset: usize,
}

impl SaltBuffer {
    fn new() -> Self {
        Self {
            bytes: [0_u8; SALT_BUFFER],
            offset: SALT_BUFFER,
        }
    }

    fn next(&mut self) -> Option<[u8; SALT_LEN]> {
        if self.offset + SALT_LEN > SALT_BUFFER {
            getrandom::fill(&mut self.bytes).ok()?;
            self.offset = 0;
        }
        let salt: [u8; SALT_LEN] = self.bytes[self.offset..self.offset + SALT_LEN]
            .try_into()
            .ok()?;
        self.offset += SALT_LEN;
        Some(salt)
    }
}

impl Salamander {
    pub(crate) fn new(password: &[u8]) -> Result<Self, ObfsError> {
        if !(MIN_PSK_LEN..=MAX_PSK_LEN).contains(&password.len()) {
            return Err(ObfsError::InvalidPassword);
        }
        Ok(Self {
            psk: Zeroizing::new(password.to_vec()),
            salts: Mutex::new(SaltBuffer::new()),
        })
    }

    fn key(&self, salt: &[u8; SALT_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(&self.psk[..]);
        hasher.update(salt);
        let mut digest = hasher.finalize();
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        key.copy_from_slice(&digest);
        digest.zeroize();
        key
    }

    pub(crate) fn seal(&self, payload: &[u8], out: &mut [u8]) -> Option<usize> {
        let salt = self
            .salts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next()?;
        self.seal_with_salt(salt, payload, out)
    }

    fn seal_with_salt(
        &self, salt: [u8; SALT_LEN], payload: &[u8], out: &mut [u8],
    ) -> Option<usize> {
        let length = payload.len().checked_add(SALT_LEN)?;
        if length > out.len() {
            return None;
        }
        out[..SALT_LEN].copy_from_slice(&salt);
        let key = self.key(&salt);
        for (index, byte) in payload.iter().enumerate() {
            out[SALT_LEN + index] = *byte ^ key[index % KEY_LEN];
        }
        Some(length)
    }

    /// Obfuscates a GSO batch. Returns `(wire length, wire segment size)`.
    fn seal_batch(
        &self, payload: &[u8], segment_size: usize, out: &mut [u8],
    ) -> Option<(usize, usize)> {
        if payload.is_empty() || segment_size == 0 || segment_size > payload.len() {
            return None;
        }
        let segments = payload.len().div_ceil(segment_size);
        if segments == 0 || segments > MAX_SEGMENTS {
            return None;
        }
        let wire_length = payload.len().checked_add(segments.checked_mul(SALT_LEN)?)?;
        if wire_length > out.len() {
            return None;
        }
        let wire_segment = segment_size.checked_add(SALT_LEN)?;
        let mut offset = 0;
        let mut written = 0;
        while offset < payload.len() {
            let length = segment_size.min(payload.len() - offset);
            let sealed = self.seal(&payload[offset..offset + length], &mut out[written..])?;
            if sealed != length + SALT_LEN {
                return None;
            }
            offset += length;
            written += sealed;
        }
        (written == wire_length).then_some((wire_length, wire_segment))
    }

    pub(crate) fn open(&self, packet: &[u8], out: &mut [u8]) -> Option<usize> {
        let length = packet.len().checked_sub(SALT_LEN)?;
        if length == 0 || length > out.len() {
            return None;
        }
        let salt: [u8; SALT_LEN] = packet[..SALT_LEN].try_into().ok()?;
        let key = self.key(&salt);
        for (index, byte) in packet[SALT_LEN..].iter().enumerate() {
            out[index] = *byte ^ key[index % KEY_LEN];
        }
        Some(length)
    }
}

/// An `AsyncUdpSocket` that obfuscates every datagram with Salamander.
pub(crate) struct ObfsSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    salamander: Salamander,
    send: Mutex<Vec<u8>>,
    recv: Mutex<Vec<u8>>,
}

impl ObfsSocket {
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>, password: &[u8]) -> Result<Self, ObfsError> {
        Ok(Self {
            inner,
            salamander: Salamander::new(password)?,
            send: Mutex::new(vec![0_u8; MAX_BUFFER]),
            recv: Mutex::new(vec![0_u8; MAX_BUFFER]),
        })
    }
}

impl AsyncUdpSocket for ObfsSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let payload = transmit.contents;
        if payload.is_empty()
            || transmit
                .segment_size
                .is_some_and(|segment| segment > MAX_DATAGRAM - SALT_LEN)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Salamander payload is outside the datagram bound",
            ));
        }
        let mut buffer = self.send.lock().unwrap_or_else(PoisonError::into_inner);
        let (length, segment_size) = match transmit.segment_size {
            Some(segment_size) => {
                let Some((length, wire_segment)) =
                    self.salamander
                        .seal_batch(payload, segment_size, &mut buffer)
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Salamander batch is outside the segment bound",
                    ));
                };
                (length, Some(wire_segment))
            }
            None => {
                let Some(length) = self.salamander.seal(payload, &mut buffer) else {
                    return Err(io::Error::other("Salamander packet is too large"));
                };
                (length, None)
            }
        };
        self.inner.try_send(&Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &buffer[..length],
            segment_size,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self, cx: &mut Context<'_>, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let mut recv = self.recv.lock().unwrap_or_else(PoisonError::into_inner);
            let mut inner_meta = [RecvMeta::default(); 1];
            let result =
                self.inner
                    .poll_recv(cx, &mut [IoSliceMut::new(&mut recv[..])], &mut inner_meta);
            let count = match result {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(count)) => count,
            };
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            let source = inner_meta[0];
            if source.len == 0 || source.stride == 0 || source.stride > source.len {
                continue;
            }
            let out = &mut bufs[0];
            if out.is_empty() {
                continue;
            }
            let mut written = 0;
            let mut stride = None;
            let mut start = 0;
            let mut valid = true;
            while start < source.len {
                let segment = (source.len - start).min(source.stride);
                if segment <= SALT_LEN {
                    valid = false;
                    break;
                }
                let Some(length) = self
                    .salamander
                    .open(&recv[start..start + segment], &mut out[written..])
                else {
                    valid = false;
                    break;
                };
                if stride.is_none() {
                    stride = Some(length);
                }
                written += length;
                start += segment;
            }
            if !valid || written == 0 {
                continue;
            }
            meta[0] = RecvMeta {
                addr: source.addr,
                len: written,
                stride: stride.unwrap_or(written),
                ecn: source.ecn,
                dst_ip: source.dst_ip,
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments().clamp(1, MAX_SEGMENTS)
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments().clamp(1, MAX_SEGMENTS)
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

impl fmt::Debug for ObfsSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("ObfsSocket").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct CaptureSocket {
        sent: Mutex<Option<(Vec<u8>, Option<usize>)>>,
    }

    impl AsyncUdpSocket for CaptureSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(ReadyPoller)
        }

        fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
            *self.sent.lock().expect("sent") =
                Some((transmit.contents.to_vec(), transmit.segment_size));
            Ok(())
        }

        fn poll_recv(
            &self, _cx: &mut Context<'_>, _bufs: &mut [IoSliceMut<'_>], _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
        }

        fn max_transmit_segments(&self) -> usize {
            4
        }
    }

    #[derive(Debug)]
    struct ReadyPoller;

    impl UdpPoller for ReadyPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn matches_the_reference_known_answer() {
        let salamander = Salamander::new(b"test").expect("salamander");
        let salt = [0_u8, 1, 2, 3, 4, 5, 6, 7];
        let payload: Vec<u8> = (0_u8..16).collect();
        let mut wire = [0_u8; 24];
        let length = salamander
            .seal_with_salt(salt, &payload, &mut wire)
            .expect("seal");
        assert_eq!(
            &wire[..length],
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xd4, 0x63, 0x18, 0x08, 0xf4, 0x9d,
                0x92, 0xdb, 0xff, 0x83, 0x7d, 0x70, 0xac, 0x3b, 0xdf, 0x12,
            ]
        );
    }

    #[test]
    fn round_trips_arbitrary_packets() {
        let salamander = Salamander::new(b"secret").expect("salamander");
        for length in [1_usize, 8, 9, 64, 1200, 2048] {
            let payload: Vec<u8> = (0..length).map(|value| value as u8).collect();
            let mut wire = vec![0_u8; length + SALT_LEN];
            let sealed = salamander.seal(&payload, &mut wire).expect("seal");
            let mut output = vec![0_u8; length];
            let opened = salamander.open(&wire[..sealed], &mut output).expect("open");
            assert_eq!(opened, length);
            assert_eq!(output, payload);
        }
    }

    #[test]
    fn tries_a_gso_batch_when_the_inner_socket_supports_it() {
        let inner = Arc::new(CaptureSocket::default());
        let socket = ObfsSocket::new(inner.clone(), b"secret").expect("socket");
        let payload: Vec<u8> = (0_u8..10).collect();
        socket
            .try_send(&Transmit {
                destination: SocketAddr::from(([127, 0, 0, 1], 1)),
                ecn: None,
                contents: &payload,
                segment_size: Some(4),
                src_ip: None,
            })
            .expect("send");
        let captured = inner.sent.lock().expect("sent").clone().expect("sent");
        assert_eq!(captured.1, Some(12));
        assert_eq!(captured.0.len(), 10 + 3 * SALT_LEN);
    }

    #[test]
    fn batches_segments_with_independent_salts() {
        let salamander = Salamander::new(b"secret").expect("salamander");
        let payload: Vec<u8> = (0_u8..10).collect();
        let mut wire = [0_u8; 64];
        let (length, segment) = salamander
            .seal_batch(&payload, 4, &mut wire)
            .expect("batch");
        assert_eq!(segment, 4 + SALT_LEN);
        assert_eq!(length, payload.len() + 3 * SALT_LEN);
        let mut decoded = Vec::new();
        let mut offset = 0;
        while offset < length {
            let size = (length - offset).min(segment);
            let mut output = [0_u8; 4];
            let opened = salamander
                .open(&wire[offset..offset + size], &mut output)
                .expect("open");
            decoded.extend_from_slice(&output[..opened]);
            offset += size;
        }
        assert_eq!(decoded, payload);
    }

    #[test]
    fn rejects_short_packets_and_wrong_psks() {
        let salamander = Salamander::new(b"secret").expect("salamander");
        let mut output = [0_u8; 16];
        assert!(salamander.open(&[0_u8; 8], &mut output).is_none());
        assert_eq!(salamander.open(&[0_u8; 9], &mut output), Some(1));

        let payload = b"hello";
        let mut wire = [0_u8; 32];
        let sealed = salamander.seal(payload, &mut wire).expect("seal");
        let wrong = Salamander::new(b"other").expect("salamander");
        let mut opened = [0_u8; 5];
        let length = wrong.open(&wire[..sealed], &mut opened).expect("open");
        assert_eq!(length, payload.len());
        assert_ne!(&opened, payload);
    }

    #[test]
    fn rejects_short_or_oversized_passwords() {
        assert!(Salamander::new(b"abc").is_err());
        assert!(Salamander::new(&vec![b'a'; MAX_PSK_LEN + 1]).is_err());
    }

    #[test]
    fn random_salts_differ() {
        let salamander = Salamander::new(b"secret").expect("salamander");
        let payload = b"same payload";
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        let first_len = salamander.seal(payload, &mut first).expect("seal");
        let second_len = salamander.seal(payload, &mut second).expect("seal");
        assert_eq!(first_len, second_len);
        assert_ne!(&first[..SALT_LEN], &second[..SALT_LEN]);
    }
}
