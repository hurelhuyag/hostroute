//! Extracts SNI from QUIC client Initial packets (RFC 9000/9001, QUIC v2 RFC 9369).
//!
//! Initial packets are encrypted with keys derived from the client's Destination Connection ID, so any on-path
//! observer can decrypt them. The ClientHello is carried in CRYPTO frames that may be spread over several packets
//! and datagrams (post-quantum key shares push it past one 1200-byte datagram).

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;

use crate::sniff::{Reader, client_hello};

pub const V1: u32 = 0x0000_0001;
pub const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = *b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a";
const SALT_V2: [u8; 20] = *b"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9";
const MAX_CRYPTO: usize = 64 * 1024;
/// CRYPTO frames kept per flow. Real clients send a handful; the cap bounds bookkeeping and reassembly work for
/// hostile ones that split the ClientHello into tiny pieces.
const MAX_FRAGMENTS: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum Quic {
    Need,
    Invalid,
    Found(Option<String>),
}

/// Smallest datagram that may carry a client Initial (RFC 9000 section 14.1); servers discard smaller ones.
const MIN_INITIAL_DATAGRAM: usize = 1200;

/// True for a datagram that can start a new flow: a client Initial, which RFC 9000 requires to be padded to
/// at least 1200 bytes. The long-header bit is the only fixed one: a client may clear the next, the "QUIC bit"
/// (RFC 9287), for a server that announced it accepts that.
pub fn is_initial(d: &[u8]) -> bool {
    if d.len() < MIN_INITIAL_DATAGRAM || d[0] & 0x80 == 0 {
        return false;
    }
    let version = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
    let ty = (d[0] >> 4) & 3;
    (version == V1 && ty == 0) || (version == V2 && ty == 1)
}

struct Keys {
    version: u32,
    dcid: Vec<u8>,
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: HeaderProtectionKey,
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label from TLS 1.3 with an empty context.
fn expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) {
    let len = (out.len() as u16).to_be_bytes();
    let label_len = [6 + label.len() as u8];
    let info: [&[u8]; 5] = [&len, &label_len, b"tls13 ", label, &[0]];
    prk.expand(&info, Len(out.len())).and_then(|okm| okm.fill(out)).expect("valid HKDF length");
}

/// Client Initial (key, iv, header protection key) for `dcid`.
fn secrets(version: u32, dcid: &[u8]) -> ([u8; 16], [u8; 12], [u8; 16]) {
    let (salt, labels): (&[u8], [&[u8]; 3]) = if version == V2 {
        (&SALT_V2, [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"])
    } else {
        (&SALT_V1, [b"quic key", b"quic iv", b"quic hp"])
    };
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
    let mut client = [0u8; 32];
    expand_label(&initial, b"client in", &mut client);
    let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client);
    let (mut key, mut iv, mut hp) = ([0u8; 16], [0u8; 12], [0u8; 16]);
    expand_label(&client, labels[0], &mut key);
    expand_label(&client, labels[1], &mut iv);
    expand_label(&client, labels[2], &mut hp);
    (key, iv, hp)
}

fn keys(version: u32, dcid: &[u8]) -> Keys {
    let (key, iv, hp) = secrets(version, dcid);
    Keys {
        version,
        dcid: dcid.to_vec(),
        aead: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).expect("16-byte key")),
        iv,
        hp: HeaderProtectionKey::new(&AES_128, &hp).expect("16-byte key"),
    }
}

/// Reassembles the ClientHello from the Initial packets of one flow.
#[derive(Default)]
pub struct Initial {
    keys: Option<Keys>,
    fragments: Vec<(u64, Vec<u8>)>,
    total: usize,
    /// Packet numbers already read.
    seen: Vec<u64>,
}

impl Initial {
    pub fn feed(&mut self, datagram: &[u8]) -> Quic {
        if self.packets(datagram).is_none() {
            return Quic::Invalid;
        }
        self.assemble()
    }

    /// Walks the coalesced long-header packets of one datagram, decrypting the Initial ones.
    fn packets(&mut self, mut d: &[u8]) -> Option<()> {
        let datagram = d.len();
        while d.first().is_some_and(|b| b & 0x80 != 0) {
            let mut r = Reader(d);
            let first = r.u8()?;
            let version = r.u32()?;
            if version != V1 && version != V2 {
                break;
            }
            let dcid_len = r.u8()? as usize;
            if dcid_len > 20 {
                return None;
            }
            let dcid = r.take(dcid_len)?;
            let scid_len = r.u8()? as usize;
            r.take(scid_len)?;
            let ty = (first >> 4) & 3;
            let (initial, retry) = if version == V2 { (ty == 1, ty == 0) } else { (ty == 0, ty == 3) };
            if retry {
                break;
            }
            if initial {
                let token_len = r.varint()? as usize;
                r.take(token_len)?;
            }
            let len = r.varint()? as usize;
            let pn_offset = d.len() - r.remaining();
            let end = pn_offset.checked_add(len).filter(|&e| e <= d.len())?;
            if initial {
                // The backend discards an Initial in a datagram this small, so its CRYPTO data must not count
                // here either: the name routed by would be one the backend never sees.
                if datagram < MIN_INITIAL_DATAGRAM {
                    return None;
                }
                self.decrypt(&d[..end], version, dcid, pn_offset)?;
            }
            d = &d[end..];
        }
        Some(())
    }

    fn decrypt(&mut self, packet: &[u8], version: u32, dcid: &[u8], pn_offset: usize) -> Option<()> {
        // Every Initial of a client's first flight carries the same version and connection ID. A packet with others
        // belongs to another connection (or is forged): mixing its CRYPTO data into this ClientHello could yield a
        // name the backend never sees, so the flow is refused instead.
        match &self.keys {
            Some(k) if k.version == version && k.dcid == dcid => {}
            Some(_) => return None,
            None => self.keys = Some(keys(version, dcid)),
        }
        let keys = self.keys.as_ref()?;
        let sample = packet.get(pn_offset + 4..pn_offset + 20)?;
        let mask = keys.hp.new_mask(sample).ok()?;
        let mut p = packet.to_vec();
        p[0] ^= mask[0] & 0x0f;
        let pn_len = (p[0] & 3) as usize + 1;
        let mut pn = 0u64;
        for i in 0..pn_len {
            p[pn_offset + i] ^= mask[1 + i];
            pn = pn << 8 | p[pn_offset + i] as u64;
        }
        let mut nonce = keys.iv;
        for (n, b) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
            *n ^= b;
        }
        let (header, payload) = p.split_at_mut(pn_offset + pn_len);
        let nonce = Nonce::assume_unique_for_key(nonce);
        let plain = keys.aead.open_in_place(nonce, Aad::from(&*header), payload).ok()?;
        // A server reads each packet number once and drops a repeat unread (a duplicated datagram, or a second
        // packet made to carry other data under the same number): so does the proxy, to assemble what the backend
        // assembles.
        if self.seen.contains(&pn) {
            return Some(());
        }
        if self.seen.len() >= MAX_FRAGMENTS {
            return None;
        }
        self.seen.push(pn);
        frames(Reader(plain), &mut self.fragments, &mut self.total)
    }

    fn assemble(&self) -> Quic {
        let mut order: Vec<&(u64, Vec<u8>)> = self.fragments.iter().collect();
        order.sort_unstable_by_key(|(offset, _)| *offset);
        let mut hello = Vec::new();
        for (offset, data) in order {
            let offset = *offset as usize;
            if offset > hello.len() {
                break;
            }
            // Retransmissions repeat the same bytes. Overlapping data that differs is refused, not resolved one way
            // or the other: the backend might resolve it the other way and see another name than the proxy routed by.
            let overlap = (hello.len() - offset).min(data.len());
            if hello[offset..offset + overlap] != data[..overlap] {
                return Quic::Invalid;
            }
            hello.extend_from_slice(&data[overlap..]);
        }
        if hello.len() < 4 {
            return Quic::Need;
        }
        let len = (hello[1] as usize) << 16 | (hello[2] as usize) << 8 | hello[3] as usize;
        if hello[0] != 1 {
            Quic::Invalid
        } else if hello.len() < 4 + len {
            Quic::Need
        } else {
            client_hello(&hello[..4 + len]).map_or(Quic::Invalid, Quic::Found)
        }
    }
}

/// Collects CRYPTO frames; rejects frame types that cannot appear in an Initial packet.
fn frames(mut r: Reader, fragments: &mut Vec<(u64, Vec<u8>)>, total: &mut usize) -> Option<()> {
    while !r.is_empty() {
        match r.varint()? {
            0x00 | 0x01 => {} // PADDING, PING
            ty @ (0x02 | 0x03) => {
                r.varint()?; // largest acknowledged
                r.varint()?; // delay
                let ranges = r.varint()?;
                r.varint()?; // first range
                for _ in 0..ranges {
                    r.varint()?;
                    r.varint()?;
                }
                if ty == 0x03 {
                    for _ in 0..3 {
                        r.varint()?;
                    }
                }
            }
            0x06 => {
                let offset = r.varint()?;
                let len = r.varint()? as usize;
                let data = r.take(len)?;
                if len == 0 {
                    continue; // carries nothing; keeping it would only cost memory and sorting
                }
                *total += len;
                if *total > MAX_CRYPTO || fragments.len() >= MAX_FRAGMENTS {
                    return None;
                }
                fragments.push((offset, data.to_vec()));
            }
            0x1c => {
                r.varint()?; // error code
                r.varint()?; // frame type
                let len = r.varint()? as usize;
                r.take(len)?;
            }
            _ => return None,
        }
    }
    Some(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::sniff::tests::client_hello_msg;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc9001_initial_keys() {
        let (key, iv, hp) = secrets(V1, &hex("8394c8f03e515708"));
        assert_eq!(key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn rfc9369_initial_keys() {
        let (key, iv, hp) = secrets(V2, &hex("8394c8f03e515708"));
        assert_eq!(key.to_vec(), hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(hp.to_vec(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    pub fn varint(v: usize) -> Vec<u8> {
        assert!(v < 1 << 14);
        if v < 64 { vec![v as u8] } else { ((v as u16) | 0x4000).to_be_bytes().to_vec() }
    }

    /// A CRYPTO frame carrying `crypto` at `offset`.
    pub fn crypto_frame(offset: usize, crypto: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend(varint(offset));
        frame.extend(varint(crypto.len()));
        frame.extend(crypto);
        frame
    }

    /// Builds a protected client Initial datagram carrying `crypto` at `offset`, padded to 1200 bytes.
    pub fn initial_datagram(version: u32, dcid: &[u8], pn: u8, offset: usize, crypto: &[u8]) -> Vec<u8> {
        protect(version, dcid, pn, crypto_frame(offset, crypto))
    }

    /// Encrypts arbitrary frame bytes into a valid Initial packet (zero-padded to a 1200-byte datagram).
    pub fn protect(version: u32, dcid: &[u8], pn: u8, plain: Vec<u8>) -> Vec<u8> {
        protect_as(version, dcid, pn, plain, 0xc0, 1200)
    }

    /// `form` is the first byte's two top bits (0xc0: long header with the QUIC bit; 0x80: with the bit cleared);
    /// the datagram is zero-padded to `size` bytes.
    pub fn protect_as(version: u32, dcid: &[u8], pn: u8, mut plain: Vec<u8>, form: u8, size: usize) -> Vec<u8> {
        let ty = if version == V2 { 1 } else { 0 };
        let mut header = vec![form | ty << 4, 0, 0, 0, 0];
        header[1..5].copy_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend(dcid);
        header.extend([0, 0]); // empty SCID, empty token
        let overhead = header.len() + 2 + 1 + 16;
        plain.resize(plain.len().max(size.saturating_sub(overhead)).max(4), 0);
        header.extend(((plain.len() + 1 + 16) as u16 | 0x4000).to_be_bytes());
        let pn_offset = header.len();
        header.push(pn);
        let k = keys(version, dcid);
        let mut nonce = k.iv;
        nonce[11] ^= pn;
        let tag = k
            .aead
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut plain)
            .unwrap();
        let mut packet = header;
        packet.extend(&plain);
        packet.extend(tag.as_ref());
        let mask = k.hp.new_mask(&packet[pn_offset + 4..pn_offset + 20]).unwrap();
        packet[0] ^= mask[0] & 0x0f;
        packet[pn_offset] ^= mask[1];
        packet
    }

    /// RFC 9287: a client may clear the QUIC bit of an Initial sent to a server that announced support for it
    /// (remembered through the token of an earlier connection). The backend decides whether it accepts that; the
    /// proxy has to route it all the same.
    #[test]
    fn initial_with_the_quic_bit_cleared_is_routed() {
        let hello = client_hello_msg(Some("grease.example.com"), 100);
        for version in [V1, V2] {
            let d = protect_as(version, b"\x01\x02\x03\x04\x05\x06\x07\x08", 0, crypto_frame(0, &hello), 0x80, 1200);
            assert!(is_initial(&d));
            assert_eq!(Initial::default().feed(&d), Quic::Found(Some("grease.example.com".into())));
        }
    }

    /// A server discards an Initial that arrives in a datagram of less than 1200 bytes (RFC 9000 section 14.1), so
    /// the proxy must not build the name it routes by from one: the backend would never see those bytes, and a later
    /// datagram could give it another name.
    #[test]
    fn initial_in_a_short_datagram_is_refused() {
        let hello = client_hello_msg(Some("a.example.com"), 1700);
        let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        let mut sniff = Initial::default();
        assert_eq!(sniff.feed(&initial_datagram(V1, dcid, 0, 0, &hello[..1000])), Quic::Need);
        let short = protect_as(V1, dcid, 1, crypto_frame(1000, &hello[1000..]), 0xc0, 0);
        assert!(short.len() < 1200);
        assert_eq!(sniff.feed(&short), Quic::Invalid);
    }

    /// A server processes each packet number once and drops a repeat unread. The proxy must do the same, or the
    /// repeat could complete a ClientHello here with a name the backend never sees.
    #[test]
    fn a_repeated_packet_number_is_ignored() {
        // The two hellos differ only in the name, which starts at byte 54.
        let (x, y) = (client_hello_msg(Some("xxx.example.com"), 50), client_hello_msg(Some("yyy.example.com"), 50));
        assert_eq!(x[..54], y[..54]);
        let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        let mut sniff = Initial::default();
        assert_eq!(sniff.feed(&initial_datagram(V1, dcid, 0, 0, &x[..54])), Quic::Need);
        assert_eq!(sniff.feed(&initial_datagram(V1, dcid, 0, 54, &x[54..])), Quic::Need, "packet number 0 again");
        assert_eq!(
            sniff.feed(&initial_datagram(V1, dcid, 1, 54, &y[54..])),
            Quic::Found(Some("yyy.example.com".into()))
        );
        // A datagram the network delivered twice changes nothing either.
        let mut sniff = Initial::default();
        let first = initial_datagram(V1, dcid, 0, 0, &x[..54]);
        assert_eq!((sniff.feed(&first), sniff.feed(&first)), (Quic::Need, Quic::Need));
        assert_eq!(
            sniff.feed(&initial_datagram(V1, dcid, 1, 54, &x[54..])),
            Quic::Found(Some("xxx.example.com".into()))
        );
    }

    #[test]
    fn sni_in_one_datagram() {
        for version in [V1, V2] {
            let hello = client_hello_msg(Some("quic.example.com"), 200);
            let d = initial_datagram(version, b"\x01\x02\x03\x04\x05\x06\x07\x08", 0, 0, &hello);
            assert!(is_initial(&d));
            assert_eq!(Initial::default().feed(&d), Quic::Found(Some("quic.example.com".into())));
        }
    }

    #[test]
    fn sni_split_over_datagrams_out_of_order() {
        let hello = client_hello_msg(Some("pq.example.com"), 1700);
        let dcid = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11";
        let first = initial_datagram(V1, dcid, 0, 0, &hello[..1000]);
        let second = initial_datagram(V1, dcid, 1, 1000, &hello[1000..]);
        let mut sniff = Initial::default();
        assert_eq!(sniff.feed(&second), Quic::Need);
        assert_eq!(sniff.feed(&first), Quic::Found(Some("pq.example.com".into())));
    }

    #[test]
    fn empty_crypto_frames_cost_nothing() {
        let hello = client_hello_msg(Some("e.example.com"), 0);
        let mut frames = [0x06, 0x00, 0x00].repeat(300);
        frames.extend([0x06, 0x00]);
        frames.extend(varint(hello.len()));
        frames.extend(&hello);
        let mut sniff = Initial::default();
        assert_eq!(sniff.feed(&protect(V1, b"\x01\x02\x03\x04", 0, frames)), Quic::Found(Some("e.example.com".into())));
        assert_eq!(sniff.fragments.len(), 1, "empty CRYPTO frames must not be stored");
    }

    #[test]
    fn too_many_fragments_are_refused() {
        let hello = client_hello_msg(Some("f.example.com"), 2000);
        let mut sniff = Initial::default();
        let mut result = Quic::Need;
        let mut offset = 0;
        for pn in 0..8u8 {
            let mut frames = Vec::new();
            while frames.len() < 1000 && offset < hello.len() - 1 {
                frames.push(0x06);
                frames.extend(varint(offset));
                frames.extend([1, hello[offset]]);
                offset += 1;
            }
            result = sniff.feed(&protect(V1, b"\x01\x02\x03\x04", pn, frames));
            if result != Quic::Need {
                break;
            }
        }
        assert_eq!(result, Quic::Invalid);
        assert!(sniff.fragments.len() <= MAX_FRAGMENTS);
    }

    #[test]
    fn conflicting_overlaps_are_refused() {
        let hello = client_hello_msg(Some("a.example.com"), 300);
        let dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08";
        // A retransmission of the same bytes is fine.
        let mut sniff = Initial::default();
        assert_eq!(sniff.feed(&initial_datagram(V1, dcid, 0, 0, &hello[..200])), Quic::Need);
        assert_eq!(
            sniff.feed(&initial_datagram(V1, dcid, 1, 100, &hello[100..])),
            Quic::Found(Some("a.example.com".into()))
        );
        // The same range again with other bytes (a second name) is not.
        let other = client_hello_msg(Some("b.example.com"), 300);
        let mut sniff = Initial::default();
        assert_eq!(sniff.feed(&initial_datagram(V1, dcid, 0, 0, &hello[..200])), Quic::Need);
        assert_eq!(sniff.feed(&initial_datagram(V1, dcid, 1, 0, &other)), Quic::Invalid);
    }

    #[test]
    fn another_connections_packets_are_refused() {
        let hello = client_hello_msg(Some("a.example.com"), 1700);
        let mut sniff = Initial::default();
        assert_eq!(
            sniff.feed(&initial_datagram(V1, b"\x01\x02\x03\x04\x05\x06\x07\x08", 0, 0, &hello[..1000])),
            Quic::Need
        );
        let elsewhere = initial_datagram(V1, b"\x09\x09\x09\x09\x09\x09\x09\x09", 1, 1000, &hello[1000..]);
        assert_eq!(sniff.feed(&elsewhere), Quic::Invalid, "other connection ID");
        let mut sniff = Initial::default();
        assert_eq!(sniff.feed(&initial_datagram(V1, b"\x01\x02\x03\x04", 0, 0, &hello[..1000])), Quic::Need);
        assert_eq!(
            sniff.feed(&initial_datagram(V2, b"\x01\x02\x03\x04", 1, 1000, &hello[1000..])),
            Quic::Invalid,
            "other version"
        );
    }

    #[test]
    fn rejects_tampered_and_short() {
        let hello = client_hello_msg(Some("x.example.com"), 0);
        let mut d = initial_datagram(V1, b"\x01\x02\x03\x04", 0, 0, &hello);
        let last = d.len() - 1;
        d[last] ^= 1;
        assert_eq!(Initial::default().feed(&d), Quic::Invalid);
        assert!(!is_initial(&d[..1000]));
        assert!(!is_initial(&[0x40; 1300]));
    }
}
