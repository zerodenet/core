//! Related integration cases share one executable; feature gates stay on cases.

#[path = "../anytls.rs"]
mod anytls;
#[path = "../http_outbound.rs"]
mod http_outbound;
#[path = "../hysteria2.rs"]
mod hysteria2;
#[path = "../hysteria2_website.rs"]
mod hysteria2_website;
#[path = "../masque.rs"]
mod masque;
#[path = "../mieru_transport.rs"]
mod mieru_transport;
#[path = "../reality_config.rs"]
mod reality_config;
#[path = "../shadowsocks_options.rs"]
mod shadowsocks_options;
#[path = "../shadowtls.rs"]
mod shadowtls;
#[path = "../tailscale.rs"]
mod tailscale;
#[path = "../tuic.rs"]
mod tuic;
#[path = "../vless_encryption.rs"]
mod vless_encryption;
#[path = "../vless_identity.rs"]
mod vless_identity;
#[path = "../vless_reverse.rs"]
mod vless_reverse;
#[path = "../vless_test_parameters.rs"]
mod vless_test_parameters;
#[path = "../vmess_cipher_names.rs"]
mod vmess_cipher_names;
#[path = "../wireguard.rs"]
mod wireguard;
