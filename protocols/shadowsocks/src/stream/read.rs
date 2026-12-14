use super::error::protocol_io;
use super::*;
impl<S> ShadowsocksAeadStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn serve_read_plain(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if self.read_plain_pos >= self.read_plain_len {
            self.read_plain_pos = 0;
            self.read_plain_len = 0;
            return false;
        }

        let available = &self.read_plain[self.read_plain_pos..self.read_plain_len];
        let n = available.len().min(buf.remaining());
        buf.put_slice(&available[..n]);
        self.read_plain_pos += n;
        true
    }

    pub(super) fn poll_read_decrypted(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 || self.serve_read_plain(buf) {
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut self.read_state {
                ReadState::Legacy => {
                    let before = buf.filled().len();
                    match Pin::new(&mut self.inner).poll_read(cx, buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(result) => result?,
                    }
                    if let Some(state) = &mut self.legacy_read {
                        state.decrypt(&mut buf.filled_mut()[before..]);
                    }
                    return Poll::Ready(Ok(()));
                }

                ReadState::Salt { buf: salt, pos } => {
                    match poll_fill_slice(&mut self.inner, cx, salt, pos, false)? {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(true) => unreachable!(),
                        Poll::Ready(false) => {
                            let password = self.read_password.take().ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "shadowsocks read password missing",
                                )
                            })?;
                            if self.cipher.is_stream() {
                                self.replay.check(salt).map_err(protocol_io)?;
                                self.legacy_read = Some(
                                    crate::shared::legacy::LegacyCipherState::new(
                                        self.cipher,
                                        &password,
                                        salt,
                                    )
                                    .map_err(protocol_io)?,
                                );
                                self.read_state = ReadState::Legacy;
                                continue;
                            }
                            let raw_key = derive_download_key(self.cipher, &password, salt)
                                .map_err(protocol_io)?;
                            self.read_key = Some(
                                StreamAeadKey::new(self.cipher, &raw_key).map_err(protocol_io)?,
                            );
                            if self.is_2022 {
                                self.modern_response_salt = Some(salt.clone());
                                // 2022 response: read the fixed-length header
                                // chunk next (carries request salt + first
                                // payload length).
                                let header_len =
                                    crate::shared::ss_2022_response_header_plain_len(salt.len())
                                        + self.cipher.tag_len();
                                self.read_state = ReadState::ResponseHeader2022 {
                                    buf: vec![0_u8; header_len],
                                    pos: 0,
                                };
                            } else {
                                self.legacy_response_salt = Some(salt.clone());
                                self.read_state = ReadState::Length {
                                    buf: [0_u8; MAX_LENGTH_FRAME_LEN],
                                    len: TCP_CHUNK_SIZE_LEN + self.cipher.tag_len(),
                                    pos: 0,
                                };
                            }
                        }
                    }
                }
                ReadState::ResponseHeader2022 { buf, pos } => {
                    match poll_fill_slice(&mut self.inner, cx, buf, pos, false)? {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(true) => unreachable!(),
                        Poll::Ready(false) => {
                            let key = self.read_key.as_ref().ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "shadowsocks read key missing",
                                )
                            })?;
                            crate::shared::decrypt_tcp_2022_single_chunk_in_place(
                                key,
                                &mut self.read_nonce,
                                buf,
                            )
                            .map_err(protocol_io)?;
                            let salt_len = self.cipher.salt_len();
                            let (header_type, _timestamp, resp_request_salt, length) =
                                crate::shared::parse_2022_response_fixed_header(buf, salt_len)
                                    .map_err(protocol_io)?;
                            if header_type != crate::shared::SS_2022_HEADER_TYPE_SERVER_STREAM {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ss: 2022 response header bad type",
                                )));
                            }
                            #[cfg(feature = "blake3")]
                            {
                                crate::shared::validate_2022_timestamp(_timestamp)
                                    .map_err(protocol_io)?;
                            }
                            // SIP022 3.1.3: the client MUST verify the echoed request salt.
                            if resp_request_salt != self.request_salt {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ss: 2022 response request salt mismatch",
                                )));
                            }
                            #[cfg(feature = "blake3")]
                            if let Some(salt) = self.modern_response_salt.take() {
                                self.replay.check_2022(&salt).map_err(protocol_io)?;
                            }
                            self.report_peer(
                                zero_platform_tokio::contract::context::ConnectFact::PeerConfirmed,
                            );
                            let expected_len = length as usize;
                            self.read_plain_pos = 0;
                            self.read_plain_len = 0;
                            self.read_plain
                                .resize(expected_len + self.cipher.tag_len(), 0);
                            self.read_state = ReadState::FirstPayload2022 {
                                expected_len,
                                pos: 0,
                            };
                        }
                    }
                }
                ReadState::FirstPayload2022 { expected_len, pos } => {
                    match poll_fill_slice(&mut self.inner, cx, &mut self.read_plain, pos, false)? {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(true) => unreachable!(),
                        Poll::Ready(false) => {
                            let key = self.read_key.as_ref().ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "shadowsocks read key missing",
                                )
                            })?;
                            crate::shared::decrypt_tcp_2022_single_chunk_in_place(
                                key,
                                &mut self.read_nonce,
                                &mut self.read_plain,
                            )
                            .map_err(protocol_io)?;
                            if self.read_plain.len() != *expected_len {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "ss: 2022 first payload length mismatch",
                                )));
                            }
                            self.read_plain_pos = 0;
                            self.read_plain_len = *expected_len;
                            self.read_state = ReadState::Length {
                                buf: [0_u8; MAX_LENGTH_FRAME_LEN],
                                len: TCP_CHUNK_SIZE_LEN + self.cipher.tag_len(),
                                pos: 0,
                            };
                            if self.serve_read_plain(buf) {
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
                ReadState::Length {
                    buf: encrypted_len,
                    len,
                    pos,
                } => match poll_fill_slice(
                    &mut self.inner,
                    cx,
                    &mut encrypted_len[..*len],
                    pos,
                    true,
                )? {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(true) => {
                        self.read_state = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(false) => {
                        let key = self.read_key.as_ref().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shadowsocks read key missing",
                            )
                        })?;
                        let expected_len = crate::shared::decrypt_tcp_chunk_length_in_place(
                            key,
                            &mut self.read_nonce,
                            &mut encrypted_len[..*len],
                        )
                        .map_err(protocol_io)?;
                        if let Some(salt) = self.legacy_response_salt.take() {
                            self.replay.check(&salt).map_err(protocol_io)?;
                        }
                        self.read_plain_pos = 0;
                        self.read_plain_len = 0;
                        self.read_plain
                            .resize(expected_len + self.cipher.tag_len(), 0);
                        self.read_state = ReadState::Payload {
                            expected_len,
                            pos: 0,
                        };
                    }
                },
                ReadState::Payload { expected_len, pos } => {
                    match poll_fill_slice(&mut self.inner, cx, &mut self.read_plain, pos, false)? {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(true) => unreachable!(),
                        Poll::Ready(false) => {
                            let key = self.read_key.as_ref().ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "shadowsocks read key missing",
                                )
                            })?;
                            let expected = *expected_len;
                            crate::shared::decrypt_tcp_chunk_payload_in_place(
                                key,
                                &mut self.read_nonce,
                                expected,
                                &mut self.read_plain,
                            )
                            .map_err(protocol_io)?;
                            self.read_plain_pos = 0;
                            self.read_plain_len = expected;
                            self.read_state = ReadState::Length {
                                buf: [0_u8; MAX_LENGTH_FRAME_LEN],
                                len: TCP_CHUNK_SIZE_LEN + self.cipher.tag_len(),
                                pos: 0,
                            };
                            if self.serve_read_plain(buf) {
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
                ReadState::Eof => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Returns `Ok(Poll::Ready(true))` on clean EOF (only when `allow_clean_eof` and `*pos == 0`),
/// and `Ok(Poll::Ready(false))` once `buf` is completely filled.
fn poll_fill_slice<S>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    pos: &mut usize,
    allow_clean_eof: bool,
) -> io::Result<Poll<bool>>
where
    S: AsyncRead + Unpin,
{
    while *pos < buf.len() {
        let mut read_buf = ReadBuf::new(&mut buf[*pos..]);
        match Pin::new(&mut *inner).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) if read_buf.filled().is_empty() => {
                if allow_clean_eof && *pos == 0 {
                    return Ok(Poll::Ready(true));
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "shadowsocks unexpected EOF",
                ));
            }
            Poll::Ready(Ok(())) => *pos += read_buf.filled().len(),
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => return Ok(Poll::Pending),
        }
    }
    Ok(Poll::Ready(false))
}
