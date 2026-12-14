//! MASQUE wire codecs: QUIC VarInt (RFC 9000), Capsules (RFC 9297/9484),
//! HTTP/3 QUIC Datagrams (RFC 9297), and URI Templates (RFC 9298/9484).

pub mod capsule;
pub mod datagram;
pub mod uri;
pub mod varint;

pub use capsule::{
    decode_capsule, encode_capsule, encode_capsule_vec, AssignedAddress, Capsule, CapsuleError,
    IpRoute, RequestedAddress, CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST, CAPSULE_DATAGRAM,
    CAPSULE_ROUTE_ADVERTISEMENT,
};
pub use datagram::{
    decode_h3_datagram, encode_h3_datagram, header_overhead, quarter_stream_id, DatagramFrameError,
    H3Datagram, DEFAULT_CONTEXT_ID,
};
pub use uri::{
    destination_host_string, expand_connect_ip_path, expand_connect_udp_path,
    parse_connect_ip_path, parse_connect_udp_path, percent_decode, percent_encode_unreserved,
    UriTemplateError,
};
pub use varint::{VarIntError, MAX_VARINT};
