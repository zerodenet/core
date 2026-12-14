//! Spec-accurate, zero-dependency HTTP/3 (RFC 9114), Static QPACK (RFC 9204),
//! and RFC 7541 Huffman codecs for MASQUE.

pub mod frame;
pub mod huffman;
pub mod qpack;

pub use frame::{
    decode_frame, decode_settings_payload, encode_control_stream_init, encode_data_frame,
    encode_frame, encode_headers_frame, encode_settings_frame, encode_settings_payload,
    is_grease_id, is_ignorable_frame_type, H3Error, H3Frame, H3Settings, FRAME_CANCEL_PUSH,
    FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID, FRAME_PUSH_PROMISE, FRAME_SETTINGS,
    H3_FRAME_ERROR, H3_FRAME_UNEXPECTED, H3_MESSAGE_ERROR, H3_MISSING_SETTINGS, H3_NO_ERROR,
    H3_SETTINGS_ERROR, MAX_H3_FRAME_PAYLOAD, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_H3_DATAGRAM, SETTINGS_MAX_FIELD_SECTION_SIZE, SETTINGS_QPACK_BLOCKED_STREAMS,
    SETTINGS_QPACK_MAX_TABLE_CAPACITY, UNI_STREAM_CONTROL, UNI_STREAM_PUSH,
    UNI_STREAM_QPACK_DECODER, UNI_STREAM_QPACK_ENCODER,
};
pub use huffman::HuffmanError;
pub use qpack::{
    decode_field_section, encode_field_section, QpackError, MAX_FIELD_SECTION_BYTES,
    MAX_HEADER_COUNT, STATIC_TABLE,
};
