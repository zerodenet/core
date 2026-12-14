use super::*;
#[derive(Clone, Copy)]
pub struct TcpPacketSpec<'a> {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub timestamps: Option<(u32, u32)>,
    pub sack_blocks: &'a [(u32, u32)],
    pub payload: &'a [u8],
}

const MAX_TCP_OPTIONS_LEN: usize = 40;

fn align_opt_len(opt_len: &mut usize, target_mod: usize) {
    while (*opt_len % 4) != target_mod {
        *opt_len += 1;
    }
}

impl TcpPacketSpec<'_> {
    fn options_len(&self) -> usize {
        let mut opt_len = 0usize;
        if self.mss.is_some() {
            opt_len += 4;
        }
        if self.sack_permitted {
            opt_len += 2;
        }
        if self.timestamps.is_some() {
            align_opt_len(&mut opt_len, 2);
            opt_len += 10;
        }
        if self.window_scale.is_some() {
            align_opt_len(&mut opt_len, 1);
            opt_len += 3;
        }
        if !self.sack_blocks.is_empty() {
            let mut candidate = opt_len;
            align_opt_len(&mut candidate, 2);
            let remaining = MAX_TCP_OPTIONS_LEN.saturating_sub(candidate);
            let max_blocks = if remaining >= 10 {
                (remaining - 2) / 8
            } else {
                0
            };
            let count = self.sack_blocks.len().min(max_blocks);
            if count > 0 {
                opt_len = candidate + 2 + count * 8;
            }
        }
        align_opt_len(&mut opt_len, 0);
        opt_len
    }
    fn tcp_header_len(&self) -> usize {
        20usize + self.options_len()
    }
    pub fn length(&self) -> Result<usize, PacketDeriveError> {
        let ip = ip_header(self.source, self.destination)?;
        let tcp = self.tcp_header_len();
        let length = ip
            .checked_add(tcp)
            .and_then(|length| length.checked_add(self.payload.len()))
            .ok_or(PacketDeriveError::Overflow)?;
        let field = if ip == 20 { length } else { length - ip };
        if field > usize::from(u16::MAX) {
            return Err(PacketDeriveError::Capacity);
        }
        Ok(length)
    }
    pub fn write_into(&self, output: &mut [u8]) -> Result<(), PacketDeriveError> {
        if output.len() != self.length()? {
            return Err(PacketDeriveError::LayoutMismatch);
        }
        let offset = ip_header(self.source, self.destination)?;
        let header = self.tcp_header_len() as u8;
        output[..offset + usize::from(header)].fill(0);
        fill_ip(output, self.source, self.destination, IPPROTO_TCP);
        output[offset..offset + 2].copy_from_slice(&self.source_port.to_be_bytes());
        output[offset + 2..offset + 4].copy_from_slice(&self.destination_port.to_be_bytes());
        output[offset + 4..offset + 8].copy_from_slice(&self.sequence.to_be_bytes());
        output[offset + 8..offset + 12].copy_from_slice(&self.acknowledgment.to_be_bytes());
        output[offset + 12] = (header / 4) << 4;
        output[offset + 13] = self.flags;
        output[offset + 14..offset + 16].copy_from_slice(&self.window.to_be_bytes());
        let opt_base = offset + 20;
        let mut opt_len = 0usize;
        if let Some(mss) = self.mss {
            output[opt_base + opt_len] = 2;
            output[opt_base + opt_len + 1] = 4;
            output[opt_base + opt_len + 2..opt_base + opt_len + 4]
                .copy_from_slice(&mss.to_be_bytes());
            opt_len += 4;
        }
        if self.sack_permitted {
            output[opt_base + opt_len] = 4;
            output[opt_base + opt_len + 1] = 2;
            opt_len += 2;
        }
        if let Some((tsval, tsecr)) = self.timestamps {
            while (opt_len % 4) != 2 {
                output[opt_base + opt_len] = 1;
                opt_len += 1;
            }
            output[opt_base + opt_len] = 8;
            output[opt_base + opt_len + 1] = 10;
            output[opt_base + opt_len + 2..opt_base + opt_len + 6]
                .copy_from_slice(&tsval.to_be_bytes());
            output[opt_base + opt_len + 6..opt_base + opt_len + 10]
                .copy_from_slice(&tsecr.to_be_bytes());
            opt_len += 10;
        }
        if let Some(shift) = self.window_scale {
            while (opt_len % 4) != 1 {
                output[opt_base + opt_len] = 1;
                opt_len += 1;
            }
            output[opt_base + opt_len] = 3;
            output[opt_base + opt_len + 1] = 3;
            output[opt_base + opt_len + 2] = shift.min(14);
            opt_len += 3;
        }
        if !self.sack_blocks.is_empty() {
            let mut candidate = opt_len;
            align_opt_len(&mut candidate, 2);
            let remaining = MAX_TCP_OPTIONS_LEN.saturating_sub(candidate);
            let max_blocks = if remaining >= 10 {
                (remaining - 2) / 8
            } else {
                0
            };
            let count = self.sack_blocks.len().min(max_blocks);
            if count > 0 {
                while opt_len < candidate {
                    output[opt_base + opt_len] = 1;
                    opt_len += 1;
                }
                output[opt_base + opt_len] = 5;
                output[opt_base + opt_len + 1] = (2 + count * 8) as u8;
                opt_len += 2;
                for &(left, right) in &self.sack_blocks[..count] {
                    output[opt_base + opt_len..opt_base + opt_len + 4]
                        .copy_from_slice(&left.to_be_bytes());
                    output[opt_base + opt_len + 4..opt_base + opt_len + 8]
                        .copy_from_slice(&right.to_be_bytes());
                    opt_len += 8;
                }
            }
        }
        while !opt_len.is_multiple_of(4) {
            output[opt_base + opt_len] = 1;
            opt_len += 1;
        }
        debug_assert_eq!(opt_len + 20, usize::from(header));
        output[offset + usize::from(header)..].copy_from_slice(self.payload);
        let sum = match (self.source, self.destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                tcp_checksum_v4(&source, &destination, &output[offset..])
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                tcp_checksum_v6(&source, &destination, &output[offset..])
            }
            _ => unreachable!("same validated IP family"),
        };
        output[offset + 16..offset + 18].copy_from_slice(&sum.to_be_bytes());
        Ok(())
    }
}
