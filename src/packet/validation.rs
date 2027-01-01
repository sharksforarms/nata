use super::*;
use crate::layer::ip;

/// Verification result for one stored checksum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumStatus {
    /// The checksum matches the encoded data.
    Valid,
    /// The checksum does not match.
    Invalid,
    /// An IPv4 UDP checksum was omitted.
    Absent,
    /// Missing IP context, fragmentation or incomplete data prevents verification.
    Unverifiable,
}

/// A checksum result indexed in packet order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checksum {
    /// Index of the layer carrying the checksum.
    pub index: usize,
    /// Verification outcome.
    pub status: ChecksumStatus,
}

impl Packet {
    /// Check declared payload lengths and built-in identifiers, versions and offsets without repair.
    pub fn validate(&self) -> Result<(), PacketError> {
        let bounds = self.checked_bounds()?;
        let end = bounds.padding_start;
        let total = self.encoded_len()? - Layers(&self.layers[bounds.frame_end..]).encoded_len()?;
        let mut remaining = total - Layers(&self.layers[end..bounds.frame_end]).encoded_len()?;
        let surplus_len = match bounds.udp_surplus {
            Some((_, index)) => self.layers[index].encoded_len()?,
            None => 0,
        };
        for (index, layer) in self.iter().take(end).enumerate() {
            let len = layer.encoded_len()?;
            let invalid = |field| PacketError::InvalidField { index, field };
            let limit = self.layer_end(index, bounds);
            let available = if limit > end {
                total
            } else if limit < end {
                remaining - surplus_len
            } else {
                remaining
            };
            let next = self.layers[..limit].get(index + 1).map(|l| l.as_ref());
            let any = layer.as_any();
            let payload_len = if let Some(ip) = any.downcast_ref::<Ipv6>() {
                let jumbo = next.and_then(|l| l.as_any().downcast_ref::<Ipv6JumboHopByHop>());
                match jumbo {
                    Some(jumbo) if ip.length.get() == 0 => {
                        Ok(Some(jumbo.jumbo_payload_length() as usize))
                    }
                    Some(_) => Err(LayerError::InvalidLength),
                    None => ip.payload_len(),
                }
            } else if let Some(udp) = any.downcast_ref::<Udp>() {
                udp.contextual_payload_len(Layers(&self.layers[..index]))
            } else {
                layer.payload_len()
            };
            if payload_len
                .map_err(|_| invalid("length"))?
                .is_some_and(|n| n != available - len)
            {
                return Err(invalid("length"));
            }
            if let Some(ip) = any.downcast_ref::<Ipv4>() {
                if ip.version != 4 {
                    return Err(invalid("version"));
                }
                if usize::from(ip.ihl.get()) * 4 != len {
                    return Err(invalid("ihl"));
                }
                if bindings::protocol(next, true).is_some_and(|v| v != ip.protocol.get()) {
                    return Err(invalid("protocol"));
                }
            } else if let Some(ip) = any.downcast_ref::<Ipv6>() {
                if ip.version != 6 {
                    return Err(invalid("version"));
                }
                if bindings::protocol(next, false).is_some_and(|v| v != ip.next_header.get()) {
                    return Err(invalid("next_header"));
                }
            } else if let Some(jumbo) = any.downcast_ref::<Ipv6JumboHopByHop>() {
                if !self.layers[..index]
                    .last()
                    .is_some_and(|l| l.as_any().is::<Ipv6>())
                {
                    return Err(invalid("jumbo"));
                }
                if !jumbo.is_aligned() {
                    return Err(invalid("jumbo_alignment"));
                }
                if next.is_some_and(|l| l.as_any().is::<Udp>()) && jumbo.next_header() != 17 {
                    return Err(invalid("next_header"));
                }
            } else if let Some(tcp) = any.downcast_ref::<Tcp>() {
                if usize::from(tcp.offset.get()) * 4 != len {
                    return Err(invalid("offset"));
                }
                if tcp.options.iter().any(|option| {
                    matches!(option, crate::layer::tcp::TcpOption::SAck { value, .. } if value.is_empty())
                }) {
                    return Err(invalid("tcp.sack"));
                }
            } else if let Some(ether) = any.downcast_ref::<Ether>() {
                if bindings::ether_type(next).is_some_and(|v| v != ether.ether_type.get()) {
                    return Err(invalid("ether_type"));
                }
            }
            remaining -= len;
        }
        Ok(())
    }

    /// Verify stored IP and transport checksums without finalizing or repairing the packet.
    pub fn verify_checksums(&self) -> Result<Vec<Checksum>, PacketError> {
        let bounds = self.checked_bounds()?;
        self.iter().try_for_each(Self::check_ready)?;
        let mut results = Vec::new();
        for (index, layer) in self.iter().enumerate() {
            let any = layer.as_any();
            let status = if any.is::<Ipv4>() {
                check(&layer.to_bytes()?)
            } else if any.is::<Tcp>() || any.is::<Udp>() || any.is::<Icmp4>() {
                self.transport_status(index, bounds)?
            } else {
                continue;
            };
            results.push(Checksum { index, status });
        }
        Ok(results)
    }

    fn transport_status(
        &self,
        index: usize,
        bounds: PacketBounds,
    ) -> Result<ChecksumStatus, PacketError> {
        use ChecksumStatus::*;
        let enclosing = Layers(&self.layers[..index]);
        let prev = enclosing.last().map(|l| l.as_any());
        let layer = self.layers[index].as_any();
        let end = self.layer_end(index, bounds);
        let data = Layers(&self.layers[index..end]).to_bytes()?;
        let surplus_len = match bounds.udp_surplus {
            Some((udp, surplus)) if index == udp => self.layers[surplus].encoded_len()?,
            _ => 0,
        };
        let ip_payload_len = data.len() + surplus_len;
        let mut bytes = Vec::new();
        let udp = layer.downcast_ref::<Udp>();
        let protocol = if udp.is_some() { 17 } else { 6 };
        if let Some(ip) = prev.and_then(|p| p.downcast_ref::<Ipv4>()) {
            if ip.offset != 0
                || ip.flags & 1 != 0
                || usize::from(ip.length.get()) != ip_payload_len + usize::from(ip.ihl.get()) * 4
            {
                return Ok(Unverifiable);
            }
            if layer.is::<Icmp4>() {
                return Ok(check(&data));
            }
            if udp.is_some_and(|u| u.checksum.get() == 0) {
                return Ok(Absent);
            }
            bytes.extend(ip.src.to_be_bytes());
            bytes.extend(ip.dst.to_be_bytes());
            bytes.extend([0, protocol]);
            bytes.extend((data.len() as u16).to_be_bytes());
        } else if let Some((ip, transport_len)) = prev
            .and_then(|p| p.downcast_ref::<Ipv6>())
            .map(|ip| (ip, u32::from(ip.length.get())))
            .or_else(|| {
                udp?;
                let (ip, jumbo) = Ipv6JumboHopByHop::udp_parent(enclosing)?;
                Some((ip, jumbo.upper_layer_length()))
            })
        {
            if transport_len as usize != ip_payload_len || layer.is::<Icmp4>() {
                return Ok(Unverifiable);
            }
            if udp.is_some_and(|u| u.checksum.get() == 0) {
                return Ok(Invalid);
            }
            bytes.extend(ip.src.to_be_bytes());
            bytes.extend(ip.dst.to_be_bytes());
            bytes.extend((data.len() as u32).to_be_bytes());
            bytes.extend([0, 0, 0, protocol]);
        } else if layer.is::<Icmp4>() {
            return Ok(check(&data));
        } else {
            return Ok(Unverifiable);
        }
        if udp.is_some_and(|u| u.effective_length(enclosing).map(|n| n as usize) != Ok(data.len()))
        {
            return Ok(Unverifiable);
        }
        bytes.extend(data);
        Ok(check(&bytes))
    }
}
fn check(bytes: &[u8]) -> ChecksumStatus {
    if ip::checksum(bytes) == 0 {
        ChecksumStatus::Valid
    } else {
        ChecksumStatus::Invalid
    }
}
