//! EK certificate chain for register/begin `ek_certs` (register.json: "EK leaf first, then intermediates", max 5).
//!
//! Intel PTT keeps the intermediate CAs (ROM CA, Kernel CA, PTT CA) in NV 0x01C00100 + 0x01C00101 as ONE continuous
//! DER stream: a certificate may cross the index boundary (on real hardware the leaf's direct issuer, "PTT CA", does).
//! So the parts are concatenated first and only then split by the ASN.1 SEQUENCE length headers. Missing indices (AMD,
//! other vendors, swtpm) just mean: leaf only. Mirrors the Windows app (`RawTpmAttestor.EkChain`).

/// NV indices holding the intermediate chain (read in this order and concatenated).
pub const EK_CHAIN_NV: [u32; 2] = [0x01C0_0100, 0x01C0_0101];
/// register.json `ek_certs.maxItems`.
pub const MAX_CERTS: usize = 5;

/// One DER TLV at `b[o..]`: (tag, header length, content length). `None` when truncated / unsupported length form.
fn tlv(b: &[u8], o: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(o)?;
    let l0 = *b.get(o + 1)? as usize;
    let (hdr, len) = if l0 < 0x80 {
        (2, l0)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 3 {
            return None;
        }
        let bytes = b.get(o + 2..o + 2 + n)?;
        (
            2 + n,
            bytes.iter().fold(0usize, |a, x| (a << 8) | *x as usize),
        )
    };
    (o.checked_add(hdr)?.checked_add(len)? <= b.len()).then_some((tag, hdr, len))
}

/// Consecutive DER SEQUENCEs from the start of `d`; stops at padding (0x00 / 0xFF), garbage or a truncated element.
pub fn split_der(d: &[u8], max: usize) -> Vec<Vec<u8>> {
    let mut r = Vec::new();
    let mut i = 0;
    while r.len() < max {
        match tlv(d, i) {
            Some((0x30, hdr, len)) if len > 0 => {
                r.push(d[i..i + hdr + len].to_vec());
                i += hdr + len;
            }
            _ => break,
        }
    }
    r
}

/// X.509 DER: the issuer and subject Name TLVs of the TBSCertificate (`None` when it does not parse).
pub fn cert_names(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (t, h, l) = tlv(der, 0)?;
    (t == 0x30).then_some(())?;
    let cert = &der[h..h + l];
    let (t, h, l) = tlv(cert, 0)?;
    (t == 0x30).then_some(())?;
    let tbs = &cert[h..h + l];
    let mut o = 0;
    let next = |want: u8, o: &mut usize| -> Option<std::ops::Range<usize>> {
        let (t, h, l) = tlv(tbs, *o)?;
        (t == want).then_some(())?;
        let r = *o..*o + h + l;
        *o = r.end;
        Some(r)
    };
    if tbs.first() == Some(&0xA0) {
        next(0xA0, &mut o)?; // version
    }
    next(0x02, &mut o)?; // serialNumber
    next(0x30, &mut o)?; // signature
    let issuer = next(0x30, &mut o)?;
    next(0x30, &mut o)?; // validity
    let subject = next(0x30, &mut o)?;
    Some((&tbs[issuer], &tbs[subject]))
}

/// `ek_certs`: the leaf (NV padding trimmed), then the intermediates found in the concatenated NV parts ordered from the
/// leaf upwards (issuer = next one's subject), then any left over in NV order; at most [`MAX_CERTS`] in total.
/// `None` parts (index missing / unreadable) are skipped.
pub fn ek_chain(leaf_nv: &[u8], nv_parts: &[Option<Vec<u8>>]) -> Vec<Vec<u8>> {
    let leaf = split_der(leaf_nv, 1)
        .pop()
        .unwrap_or_else(|| leaf_nv.to_vec());
    let all: Vec<u8> = nv_parts.iter().flatten().flatten().copied().collect();
    let mut rest = split_der(&all, MAX_CERTS - 1);
    let mut r = vec![leaf];
    while !rest.is_empty() && r.len() < MAX_CERTS {
        let Some((issuer, _)) = cert_names(r.last().unwrap()) else {
            break;
        };
        let Some(i) = rest
            .iter()
            .position(|c| cert_names(c).is_some_and(|(_, s)| s == issuer))
        else {
            break;
        };
        let c = rest.remove(i);
        r.push(c);
    }
    for c in rest {
        if r.len() < MAX_CERTS {
            r.push(c);
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        let n = content.len();
        if n < 0x80 {
            v.push(n as u8);
        } else if n < 0x100 {
            v.extend([0x81, n as u8]);
        } else {
            v.extend([0x82, (n >> 8) as u8, n as u8]);
        }
        v.extend_from_slice(content);
        v
    }

    fn name(cn: &str) -> Vec<u8> {
        // Name ::= SEQUENCE OF SET OF AttributeTypeAndValue (CN = 2.5.4.3, UTF8String)
        let atv = [der(0x06, &[0x55, 0x04, 0x03]), der(0x0C, cn.as_bytes())].concat();
        der(0x30, &der(0x31, &der(0x30, &atv)))
    }

    /// Structurally valid X.509 skeleton (version, serial, alg, issuer, validity, subject, spki), `pad` bytes of filler.
    fn cert(subject: &str, issuer: &str, pad: usize) -> Vec<u8> {
        let alg = der(
            0x30,
            &der(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
            ),
        );
        let validity = der(
            0x30,
            &[der(0x17, b"260101000000Z"), der(0x17, b"360101000000Z")].concat(),
        );
        let spki = der(
            0x30,
            &[alg.clone(), der(0x03, &vec![0x5A; 200 + pad])].concat(),
        );
        let tbs = der(
            0x30,
            &[
                der(0xA0, &der(0x02, &[2])),
                der(0x02, &[1, 2, 3, pad as u8]),
                alg.clone(),
                name(issuer),
                validity,
                name(subject),
                spki,
            ]
            .concat(),
        );
        der(0x30, &[tbs, alg, der(0x03, &[0u8; 65])].concat())
    }

    struct Fixture {
        leaf: Vec<u8>,
        ptt: Vec<u8>,
        kernel: Vec<u8>,
        rom: Vec<u8>,
    }

    fn fixture() -> Fixture {
        Fixture {
            rom: cert("ODCA ROM CA", "ODCA ROM CA", 40),
            kernel: cert("ODCA Kernel CA", "ODCA ROM CA", 60),
            ptt: cert("ODCA PTT CA", "ODCA Kernel CA", 80),
            leaf: cert("EK leaf", "ODCA PTT CA", 0),
        }
    }

    #[test]
    fn names_parse() {
        let f = fixture();
        let (i, s) = cert_names(&f.kernel).unwrap();
        assert_eq!(i, name("ODCA ROM CA").as_slice());
        assert_eq!(s, name("ODCA Kernel CA").as_slice());
        assert!(cert_names(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
        assert!(cert_names(&[]).is_none());
    }

    #[test]
    fn chain_spans_both_nv_indices_and_is_ordered_from_leaf() {
        let f = fixture();
        // NV order as on Intel PTT: ROM CA, Kernel CA, PTT CA; PTT CA is cut by the 0x01C00100 / 0x01C00101 boundary
        let nv = [f.rom.clone(), f.kernel.clone(), f.ptt.clone()].concat();
        let cut = f.rom.len() + f.kernel.len() + 100;
        let part1 = nv[..cut].to_vec();
        let part2 = [&nv[cut..], &[0xFF; 7][..]].concat();
        let leaf_nv = [f.leaf.clone(), vec![0xFF, 0xFF]].concat();
        let got = ek_chain(&leaf_nv, &[Some(part1.clone()), Some(part2)]);
        assert_eq!(
            got,
            vec![
                f.leaf.clone(),
                f.ptt.clone(),
                f.kernel.clone(),
                f.rom.clone()
            ]
        );
        // splitting per index would have lost the PTT CA: the concatenation is what makes it whole
        assert_eq!(split_der(&part1, 4).len(), 2);
    }

    #[test]
    fn missing_or_unreadable_indices() {
        let f = fixture();
        let nv = [f.rom.clone(), f.kernel.clone(), f.ptt.clone()].concat();
        let cut = f.rom.len() + f.kernel.len() + 100;
        // second index missing: leaf + the complete ones in NV order (the cut PTT CA is dropped)
        let got = ek_chain(&f.leaf, &[Some(nv[..cut].to_vec()), None]);
        assert_eq!(got, vec![f.leaf.clone(), f.rom.clone(), f.kernel.clone()]);
        // no intermediate indices (AMD, other vendors, swtpm): leaf only
        assert_eq!(ek_chain(&f.leaf, &[None, None]), vec![f.leaf.clone()]);
        assert_eq!(ek_chain(&f.leaf, &[]), vec![f.leaf.clone()]);
    }

    #[test]
    fn truncated_and_garbage_input() {
        let f = fixture();
        // truncated: the element whose length runs past the end is not emitted
        assert!(split_der(&f.rom[..f.rom.len() - 1], 4).is_empty());
        assert!(split_der(&[0x30, 0x82, 0x01], 4).is_empty());
        assert!(split_der(&[0x30], 4).is_empty());
        assert!(split_der(&[], 4).is_empty());
        // garbage / padding / unsupported length forms
        assert!(split_der(&[0xFF; 64], 4).is_empty());
        assert!(split_der(&[0x00; 64], 4).is_empty());
        assert!(split_der(&[0x30, 0x80, 0x00, 0x00], 4).is_empty()); // indefinite length (not DER)
        assert!(split_der(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF], 4).is_empty());
        assert!(split_der(&[0x30, 0x00], 4).is_empty());
        // garbage after a valid certificate stops the split, the good one is kept
        let got = ek_chain(
            &f.leaf,
            &[Some([f.ptt.clone(), vec![0x13, 0x37, 0x00]].concat())],
        );
        assert_eq!(got, vec![f.leaf.clone(), f.ptt.clone()]);
        // garbage only: leaf only; a leaf that is not DER is passed through unchanged (server decides)
        assert_eq!(
            ek_chain(&f.leaf, &[Some(vec![0xDE, 0xAD]), Some(vec![0xBE, 0xEF])]),
            vec![f.leaf.clone()]
        );
        assert_eq!(ek_chain(&[1, 2, 3], &[None]), vec![vec![1, 2, 3]]);
        // unrelated intermediates (no issuer match) still go out after the leaf, in NV order
        let other = cert("Other CA", "Other Root", 5);
        assert_eq!(
            ek_chain(&f.leaf, &[Some(other.clone())]),
            vec![f.leaf.clone(), other]
        );
    }

    #[test]
    fn at_most_five() {
        let f = fixture();
        let many: Vec<u8> = (0..8)
            .flat_map(|i| cert(&format!("X{i}"), "Y", i))
            .collect();
        let got = ek_chain(&f.leaf, &[Some(many)]);
        assert_eq!(got.len(), MAX_CERTS);
        assert_eq!(got[0], f.leaf);
    }
}
