//! Just enough DNS to answer single-question queries for the canary zone.

use std::net::Ipv4Addr;

const HEADER: usize = 12;
const TYPE_A: u16 = 1;
const TTL_SECS: u32 = 1;

pub struct Query<'a> {
    packet: &'a [u8],
    /// End of the question section.
    end: usize,
    pub name: String,
    kind: u16,
}

impl<'a> Query<'a> {
    pub fn parse(packet: &'a [u8]) -> Option<Self> {
        let is_query = packet.get(2)? & 0xf8 == 0; // QR = 0, OPCODE = 0
        if !is_query || packet.get(4..6)? != [0, 1] {
            return None;
        }
        let mut name = String::new();
        let mut at = HEADER;
        loop {
            let len = usize::from(*packet.get(at)?);
            at += 1;
            match len {
                0 => break,
                1..=63 => {
                    let label = packet.get(at..at + len)?;
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.push_str(&String::from_utf8_lossy(label));
                    at += len;
                }
                _ => return None, // compression makes no sense in a question
            }
        }
        let kind = packet.get(at..at + 2)?;
        packet.get(at + 2..at + 4)?;
        Some(Self {
            packet,
            end: at + 4,
            name,
            kind: u16::from_be_bytes([kind[0], kind[1]]),
        })
    }

    pub fn is_within(&self, zone: &str) -> bool {
        let zone = zone.trim_matches('.').to_ascii_lowercase();
        let name = self.name.to_ascii_lowercase();
        !zone.is_empty() && (name == zone || name.ends_with(&format!(".{zone}")))
    }

    /// Authoritative reply, or REFUSED outside the zone. Barely larger than the query, so
    /// it is useless for amplification.
    pub fn reply(&self, in_zone: bool, answer: Option<Ipv4Addr>) -> Vec<u8> {
        let answer = answer.filter(|_| in_zone && self.kind == TYPE_A);
        let recursion_desired = self.packet[2] & 1;
        let mut out = Vec::with_capacity(self.end + 16);
        out.extend_from_slice(&self.packet[..2]);
        out.push(0x84 | recursion_desired);
        out.push(if in_zone { 0 } else { 5 });
        out.extend([0, 1, 0, u8::from(answer.is_some()), 0, 0, 0, 0]);
        out.extend_from_slice(&self.packet[HEADER..self.end]);
        if let Some(ip) = answer {
            out.extend([0xc0, HEADER as u8, 0, 1, 0, 1]);
            out.extend(TTL_SECS.to_be_bytes());
            out.extend([0, 4]);
            out.extend(ip.octets());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str) -> Vec<u8> {
        let mut packet = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend(label.as_bytes());
        }
        packet.extend([0, 0, 1, 0, 1]);
        packet
    }

    #[test]
    fn answers_inside_the_zone_only() {
        let packet = query("Abc.T.example");
        let q = Query::parse(&packet).unwrap();
        assert_eq!(q.name, "Abc.T.example");
        assert!(q.is_within("t.example.") && !q.is_within("other") && !q.is_within(""));
        let reply = q.reply(true, Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(reply[..8], [0xab, 0xcd, 0x85, 0, 0, 1, 0, 1]);
        assert!(reply.ends_with(&[0, 4, 192, 0, 2, 1]));
        assert_eq!(q.reply(false, None)[3], 5);
    }

    #[test]
    fn malformed_packets_are_ignored() {
        let packet = query("a.example");
        for len in 0..packet.len() {
            assert!(Query::parse(&packet[..len]).is_none());
        }
        let mut response = packet;
        response[2] = 0x80;
        assert!(Query::parse(&response).is_none());
    }
}
