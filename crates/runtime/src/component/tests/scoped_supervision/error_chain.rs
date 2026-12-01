//! Ordinary standard wrappers must retain a leaf's original severity.
use super::*;
use std::error::Error;
use zero_platform_tokio::contract::RetainedError;

#[test]
fn transparent_standard_wrappers_cannot_skip_a_leaf_host_or_demote_ordinary_component_io() {
    for impact in [Impact::Host, Impact::Component] {
        let leaf = Arc::new(ChannelError::new(Stage::Receive, Reason::Io, impact));
        assert!(leaf.source().is_none(), "Host must be an actual leaf");
        let retained = RetainedError::from(leaf.clone());
        let wrappers: Vec<Box<dyn Error + Send + Sync>> = vec![
            Box::new(leaf.clone()),
            Box::new(Box::new(leaf.clone())),
            Box::new(Arc::new(Box::new(ChannelError::new(
                Stage::Receive,
                Reason::Io,
                impact,
            )))),
            Box::new(Box::new(Box::new(ChannelError::new(
                Stage::Receive,
                Reason::Io,
                impact,
            )))),
            Box::new(Arc::new(leaf.clone())),
            Box::new(retained.clone()),
            Box::new(Box::new(retained.clone())),
            Box::new(Arc::new(retained)),
        ];
        for wrapper in wrappers {
            let io = std::io::Error::other(wrapper);
            let outer =
                ChannelError::new(Stage::Close, Reason::Io, Impact::Component).with_source(io);
            assert_eq!(safely_component_scoped(&outer), impact == Impact::Component);
        }
    }
    let ordinary = ChannelError::new(Stage::Close, Reason::Io, Impact::Component)
        .with_source(std::io::Error::other("ordinary component diagnostic"));
    assert!(safely_component_scoped(&ordinary));
}

#[test]
fn cyclic_error_source_remains_unsafe() {
    #[derive(Debug)]
    struct Cycle;
    impl std::fmt::Display for Cycle {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("cyclic diagnostic")
        }
    }
    impl Error for Cycle {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(self)
        }
    }

    let wrapped = ChannelError::new(Stage::Close, Reason::Io, Impact::Component).with_source(Cycle);
    assert!(!safely_component_scoped(&wrapped));
}
