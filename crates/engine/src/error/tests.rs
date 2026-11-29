use super::*;
use std::{error::Error, sync::Arc};
use zero_error::{
    channel::{Impact, Reason, Stage},
    ChannelError,
};

#[test]
fn io_source_retains_original_host_leaf_and_runtime_conversion_custody() {
    let original = Arc::new(ChannelError::new(Stage::Close, Reason::Io, Impact::Host));
    let error = EngineError::from(io::Error::new(io::ErrorKind::TimedOut, original.clone()));
    assert_eq!(error.code(), "io");
    assert_eq!(error.to_string(), original.to_string());
    let io = Error::source(&error)
        .expect("the original I/O wrapper must remain inspectable")
        .downcast_ref::<io::Error>()
        .expect("transparent forwarding must not skip the custom Host leaf");
    assert_eq!(io.kind(), io::ErrorKind::TimedOut);
    assert!(Arc::ptr_eq(
        io.get_ref()
            .unwrap()
            .downcast_ref::<Arc<ChannelError>>()
            .unwrap(),
        &original,
    ));
    let runtime: RuntimeError = error.into();
    let EngineError::Io(io) = EngineError::from(runtime) else {
        panic!("the same original I/O must survive the neutral runtime round trip");
    };
    assert_eq!(io.kind(), io::ErrorKind::TimedOut);
    assert!(Arc::ptr_eq(
        io.get_ref()
            .unwrap()
            .downcast_ref::<Arc<ChannelError>>()
            .unwrap(),
        &original,
    ));
}
