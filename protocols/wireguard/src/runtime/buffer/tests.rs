use super::*;

#[test]
fn vector_boundary_reclaims_unique_engine_storage_without_new_payload_allocation() {
    let packet = Packet::copy_from(&b"exclusive storage"[..]);
    let pointer = packet.as_ptr();
    let bytes = owned_packet(packet).into_vec();
    assert_eq!(bytes.as_ptr(), pointer);
    assert_eq!(bytes, b"exclusive storage");
}

#[test]
fn unpooled_packet_keeps_its_slice_offset_and_disjoint_prefix_until_vector_boundary() {
    let mut packet = Packet::copy_from(&b"headpayload"[..]);
    let allocation = packet.as_ptr();
    let prefix = packet.buf_mut().split_to(4);
    let slice = packet.as_ptr();
    let mut buffer = owned_packet(packet);
    assert_eq!(buffer.as_ptr(), slice);
    assert_eq!(buffer.as_ref(), b"payload");
    buffer[0] = b'P';
    assert_eq!(prefix.as_ref(), b"head");
    drop(prefix);
    let bytes = buffer.into_vec();
    assert_eq!(bytes.as_ptr(), allocation);
    assert_eq!(bytes, b"Payload");
}
