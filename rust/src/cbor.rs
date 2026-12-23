//! Minimal CBOR encoder: only the shapes WebAuthn needs (ints, byte/text strings, maps).

pub enum Val {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Map(Vec<(Val, Val)>),
}

fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

impl Val {
    pub fn text(s: &str) -> Val {
        Val::Text(s.to_string())
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Val::Int(i) if *i >= 0 => head(0, *i as u64, out),
            Val::Int(i) => head(1, (-1 - *i) as u64, out),
            Val::Bytes(b) => {
                head(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Val::Text(s) => {
                head(3, s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Val::Map(pairs) => {
                head(5, pairs.len() as u64, out);
                for (k, v) in pairs {
                    k.encode(out);
                    v.encode(out);
                }
            }
        }
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_use_the_shortest_form() {
        assert_eq!(Val::Int(0).to_vec(), [0x00]);
        assert_eq!(Val::Int(23).to_vec(), [0x17]);
        assert_eq!(Val::Int(24).to_vec(), [0x18, 24]);
        assert_eq!(Val::Int(256).to_vec(), [0x19, 1, 0]);
        assert_eq!(Val::Int(-1).to_vec(), [0x20]);
        assert_eq!(Val::Int(-7).to_vec(), [0x26]);
        assert_eq!(Val::Int(-25).to_vec(), [0x38, 24]);
    }

    #[test]
    fn strings_and_maps() {
        assert_eq!(Val::text("fmt").to_vec(), [0x63, b'f', b'm', b't']);
        assert_eq!(Val::Bytes(vec![1, 2]).to_vec(), [0x42, 1, 2]);
        assert_eq!(Val::Map(vec![(Val::Int(1), Val::Int(2))]).to_vec(), [0xa1, 0x01, 0x02]);
        assert_eq!(Val::Map(vec![]).to_vec(), [0xa0]);
    }
}
