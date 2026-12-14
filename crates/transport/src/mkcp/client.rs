use super::{
    stream::{connection, Input},
    MkcpStream, Settings,
};
use std::io;
pub async fn connect(
    server: &str,
    port: u16,
    settings: Settings,
    sockets: &crate::OutboundDatagramSocketFactory,
) -> io::Result<MkcpStream> {
    settings.validate()?;
    if sockets.is_relay()
        && sockets
            .final_mask()
            .udp()
            .iter()
            .any(|mask| matches!(mask, crate::finalmask::udp::Mask::Xicmp { .. }))
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw ICMP cannot bypass a datagram relay",
        ));
    }
    let addresses = sockets.resolve_server_addresses(server, port).await?;
    let mut last = None;
    for peer in addresses {
        // Capture one atomic egress/protector snapshot for both underlying UDP
        // socket creation and FinalMask wrapping.
        let selection = sockets.select_egress(peer);
        let wrapped = async {
            if !sockets.is_relay() {
                selection.ensure_connectable()?;
            }
            let socket = sockets.open_socket_with_selection(peer, &selection).await?;
            let protector = selection.socket_protector();
            crate::finalmask::Socket::wrap_with_egress_and_protector(
                socket,
                sockets.final_mask().udp(),
                false,
                selection.interface(),
                protector.as_deref(),
            )
        }
        .await;
        match wrapped {
            Ok(socket) => {
                let socket = crate::finalmask::packet_socket::from_socket(socket);
                let (stream, driver) = connection(
                    socket.clone(),
                    peer,
                    rand::random(),
                    settings,
                    Input::Socket(socket, peer),
                )?;
                tokio::spawn(async move {
                    if let Err(error) = driver.await {
                        tracing::debug!(%error,"mKCP carrier ended");
                    }
                });
                return Ok(stream);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "mKCP endpoint resolved to no addresses",
        )
    }))
}
