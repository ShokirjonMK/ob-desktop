//! Minimal EDID 1.x parser (`/sys/class/drm/card*-*/edid`): manufacturer, product code, serial, physical size, preferred mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edid {
    /// 3-letter PnP id ("DEL", "SAM", "BOE", ...)
    pub mfr: String,
    /// product code, hex
    pub product: String,
    /// numeric serial (bytes 12..16) or the 0xFF descriptor text; None when zero/absent
    pub serial: Option<String>,
    pub size_cm: Option<[u32; 2]>,
    /// preferred (first detailed timing) mode, e.g. `2560x1440`
    pub res: String,
}

const HEADER: [u8; 8] = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];

pub fn parse(b: &[u8]) -> Option<Edid> {
    if b.len() < 128 || b[..8] != HEADER {
        return None;
    }
    // checksum of the base block
    if b[..128].iter().fold(0u8, |a, x| a.wrapping_add(*x)) != 0 {
        return None;
    }
    let m = u16::from_be_bytes([b[8], b[9]]);
    let letter = |v: u16| (b'A' - 1 + (v & 0x1f) as u8) as char;
    let mfr: String = [letter(m >> 10), letter(m >> 5), letter(m)]
        .iter()
        .collect();
    let product = format!("{:04x}", u16::from_le_bytes([b[10], b[11]]));
    let num_serial = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
    let mut text_serial = None;
    let mut res = String::new();
    for d in 0..4 {
        let o = 54 + d * 18;
        let blk = &b[o..o + 18];
        if blk[0] == 0 && blk[1] == 0 {
            if blk[3] == 0xff {
                let s: String = blk[5..18]
                    .iter()
                    .take_while(|c| **c != 0x0a)
                    .map(|c| *c as char)
                    .collect();
                let s = s.trim().to_string();
                if !s.is_empty() {
                    text_serial = Some(s);
                }
            }
        } else if res.is_empty() {
            let h = blk[2] as u32 | ((blk[4] as u32 & 0xf0) << 4);
            let v = blk[5] as u32 | ((blk[7] as u32 & 0xf0) << 4);
            if h > 0 && v > 0 {
                res = format!("{h}x{v}");
            }
        }
    }
    let serial = text_serial.or(if num_serial != 0 {
        Some(num_serial.to_string())
    } else {
        None
    });
    let size_cm = if b[21] > 0 && b[22] > 0 {
        Some([b[21] as u32, b[22] as u32])
    } else {
        None
    };
    Some(Edid {
        mfr,
        product,
        serial,
        size_cm,
        res,
    })
}

#[cfg(test)]
pub(crate) fn sample() -> Vec<u8> {
    // synthetic but well-formed EDID: "DEL", product 0xa0c1, serial 0x12345678, 53x30 cm, 2560x1440, text serial "ABC123"
    let mut b = vec![0u8; 128];
    b[..8].copy_from_slice(&HEADER);
    let m: u16 = ((b'D' - b'A' + 1) as u16) << 10
        | ((b'E' - b'A' + 1) as u16) << 5
        | (b'L' - b'A' + 1) as u16;
    b[8..10].copy_from_slice(&m.to_be_bytes());
    b[10..12].copy_from_slice(&0xa0c1u16.to_le_bytes());
    b[12..16].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    b[18] = 1;
    b[19] = 4;
    b[21] = 53;
    b[22] = 30;
    // detailed timing #1: pixel clock non-zero, 2560 x 1440
    b[54] = 0x56;
    b[55] = 0x5e;
    b[56] = (2560 & 0xff) as u8;
    b[58] = ((2560 >> 8) << 4) as u8;
    b[59] = (1440 & 0xff) as u8;
    b[61] = ((1440 >> 8) << 4) as u8;
    // descriptor #2: serial text
    let o = 72;
    b[o + 3] = 0xff;
    b[o + 5..o + 11].copy_from_slice(b"ABC123");
    b[o + 11] = 0x0a;
    let sum = b[..127].iter().fold(0u8, |a, x| a.wrapping_add(*x));
    b[127] = 0u8.wrapping_sub(sum);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sample() {
        let e = parse(&sample()).unwrap();
        assert_eq!(e.mfr, "DEL");
        assert_eq!(e.product, "a0c1");
        assert_eq!(
            e.serial.as_deref(),
            Some("ABC123"),
            "text serial wins over the numeric one"
        );
        assert_eq!(e.size_cm, Some([53, 30]));
        assert_eq!(e.res, "2560x1440");
    }

    #[test]
    fn rejects_garbage_and_bad_checksum() {
        assert!(parse(&[0u8; 10]).is_none());
        let mut s = sample();
        s[100] ^= 1;
        assert!(parse(&s).is_none());
    }
}
