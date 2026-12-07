//! Related integration cases share one executable; feature gates stay on cases.

#[path = "../device_channels.rs"]
mod device_channels;
#[path = "../prefix_mask.rs"]
mod prefix_mask;
#[path = "../system_routes.rs"]
mod system_routes;

#[path = "../adopt.rs"]
mod adopt;
#[path = "../external_fd.rs"]
mod external_fd;
