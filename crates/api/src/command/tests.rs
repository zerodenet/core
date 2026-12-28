use super::{CommandRequest, DiagnosticsProbeTcpHalfCloseCommand, TunStopCommand};
use crate::Permission;
use serde_json::json;

#[test]
fn tun_stop_accepts_and_serializes_empty_object_params() {
    let request: CommandRequest = serde_json::from_value(json!({
        "method": "tun.stop",
        "params": {}
    }))
    .expect("deserialize tun.stop with standard command object params");

    assert_eq!(request, CommandRequest::TunStop(TunStopCommand {}));
    let value = serde_json::to_value(request).expect("serialize tun.stop command");
    assert_eq!(value["method"], "tun.stop");
    assert_eq!(value["params"], json!({}));
}

#[test]
fn diagnostics_probe_tcp_half_close_roundtrips_and_requires_admin() {
    let request: CommandRequest = serde_json::from_value(json!({
        "method": "diagnostics.probe_tcp_half_close",
        "params": {
            "target_tag": "node-a",
            "operation_id": "op-hc-1"
        }
    }))
    .expect("deserialize diagnostics.probe_tcp_half_close");

    assert_eq!(
        request,
        CommandRequest::DiagnosticsProbeTcpHalfClose(DiagnosticsProbeTcpHalfCloseCommand {
            target_tag: "node-a".to_owned(),
            operation_id: Some("op-hc-1".to_owned()),
        })
    );
    assert_eq!(request.required_permission(), Permission::Admin);
    let value = serde_json::to_value(request).expect("serialize probe_tcp_half_close");
    assert_eq!(value["method"], "diagnostics.probe_tcp_half_close");
    assert_eq!(
        value["params"],
        json!({ "target_tag": "node-a", "operation_id": "op-hc-1" })
    );
}
