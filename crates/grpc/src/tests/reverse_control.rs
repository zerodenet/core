use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status, Streaming};
use zero_api::{
    ApiError, ApiErrorCode, ApiResult, CommandRequest, CommandResponse, CommandService,
    EventFilter, EventReplay, EventSource, EventStream, HealthSnapshot, QueryRequest,
    QueryResponse, QueryService, RawApiEvent, RawResponse,
};
use zero_config::ControlConnectConfig;
use zero_connector::{
    prepare_control_link, ControlLinkOptions, ControlLinkTransports, SystemControlLinkDialer,
};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits};

use crate::pb::reverse_control_server::{ReverseControl, ReverseControlServer};
use crate::pb::ControlEnvelope;
use crate::GrpcControlLinkTransport;

#[derive(Clone)]
struct MockGrpcHandle;

struct EmptyStream;
impl EventStream for EmptyStream {
    fn recv(&self) -> Option<RawApiEvent> {
        None
    }
    fn try_recv(&self) -> Option<RawApiEvent> {
        None
    }
}

impl QueryService for MockGrpcHandle {
    fn query(&self, request: QueryRequest) -> ApiResult<QueryResponse> {
        match request {
            QueryRequest::Health(_) => Ok(QueryResponse::Health(HealthSnapshot {
                core_instance_id: "core-grpc-1".to_owned(),
                engine_build_id: "test-build".to_owned(),
                started_at_unix_ms: Some(1_700_000_000_000),
                healthy: true,
                ..Default::default()
            })),
            _ => Err(ApiError::new(
                ApiErrorCode::Unsupported,
                "unsupported mock query",
            )),
        }
    }
}

impl CommandService for MockGrpcHandle {
    fn execute(&self, _command: CommandRequest) -> ApiResult<CommandResponse> {
        Ok(CommandResponse::accepted())
    }
}

impl EventSource for MockGrpcHandle {
    type Stream = EmptyStream;
    fn subscribe(&self, _filter: EventFilter) -> ApiResult<Self::Stream> {
        Ok(EmptyStream)
    }
    fn latest(&self, _limit: usize, _filter: EventFilter) -> ApiResult<Vec<RawApiEvent>> {
        Ok(Vec::new())
    }
    fn since(&self, sequence: u64, _limit: usize, _filter: EventFilter) -> ApiResult<EventReplay> {
        Ok(EventReplay {
            core_instance_id: "core-grpc-1".to_owned(),
            requested_after: sequence,
            actual_from: sequence,
            has_gap: false,
            events: Vec::new(),
        })
    }
}

struct MockPanelReverseServer {
    captured_meta: Arc<Mutex<BTreeMap<String, String>>>,
    verified_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

#[tonic::async_trait]
impl ReverseControl for MockPanelReverseServer {
    type SessionStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<ControlEnvelope, Status>> + Send + 'static>>;

    async fn session(
        &self,
        request: Request<Streaming<ControlEnvelope>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        {
            let mut map = self.captured_meta.lock().unwrap();
            for kv in request.metadata().iter() {
                if let tonic::metadata::KeyAndValueRef::Ascii(key, val) = kv {
                    if let Ok(text) = val.to_str() {
                        map.insert(key.as_str().to_owned(), text.to_owned());
                    }
                }
            }
        }
        let mut inbound = request.into_inner();
        let (tx, rx) = mpsc::channel::<Result<ControlEnvelope, Status>>(16);
        let verified_tx = self.verified_tx.clone();

        tokio::spawn(async move {
            // Send Ping, Query, and Command over the reverse gRPC stream.
            for frame in [
                r#"{"type":"ping","id":"g-ping"}"#,
                r#"{"type":"query","id":100,"request":{"health":{}}}"#,
                r#"{"type":"command","id":101,"method":"mode.set","params":{"mode":"rule"}}"#,
            ] {
                tx.send(Ok(ControlEnvelope {
                    payload: frame.as_bytes().to_vec(),
                }))
                .await
                .unwrap();
            }

            let mut received = BTreeMap::new();
            for _ in 0..3 {
                let env = inbound.message().await.unwrap().unwrap();
                let resp: RawResponse = serde_json::from_slice(&env.payload).unwrap();
                let id_key = resp.id.as_ref().unwrap().to_string();
                received.insert(id_key, resp);
            }
            assert!(received["\"g-ping\""].ok);
            assert_eq!(
                received["\"g-ping\""].result,
                Some(serde_json::json!("pong"))
            );
            assert!(received["100"].ok);
            assert_eq!(
                received["100"].result.as_ref().unwrap()["health"]["core_instance_id"],
                "core-grpc-1"
            );
            assert!(received["101"].ok);
            assert_eq!(received["101"].result.as_ref().unwrap()["accepted"], true);

            if let Some(done) = verified_tx.lock().unwrap().take() {
                let _ = done.send(());
            }

            // Wait for client close.
            while let Ok(Some(_)) = inbound.message().await {}
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

#[tokio::test]
async fn grpc_reverse_control_link_exchanges_frames_metadata_and_retires_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let captured_meta = Arc::new(Mutex::new(BTreeMap::new()));
    let (verified_tx, verified_rx) = oneshot::channel();
    let (server_stop_tx, server_stop_rx) = oneshot::channel::<()>();

    let server_service = MockPanelReverseServer {
        captured_meta: captured_meta.clone(),
        verified_tx: Arc::new(Mutex::new(Some(verified_tx))),
    };
    let server_task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(ReverseControlServer::new(server_service))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                let _ = server_stop_rx.await;
            })
            .await
            .unwrap();
    });

    let mut headers = BTreeMap::new();
    headers.insert("X-Region".to_owned(), "tokyo".to_owned());
    let config = ControlConnectConfig {
        urls: vec![format!("grpc://{addr}")],
        api_key: Some("grpc-token-99".to_owned()),
        api_key_env: None,
        source_id: Some("node-jp-1".to_owned()),
        headers,
        detour: None,
        tls: None,
        allow_insecure: false,
        heartbeat_interval_ms: 10_000,
        heartbeat_timeout_ms: 5_000,
        connect_timeout_ms: 15_000,
        reconnect_initial_delay_ms: 30,
        reconnect_max_delay_ms: 100,
        auto_subscribe_events: None,
        announce_health_on_connect: false,
        permissions: None,
    };

    let budget = ControlBudget::new(ControlBudgetLimits::from_runtime(
        &zero_config::RuntimeOptionsConfig::default(),
    ));
    let transports =
        ControlLinkTransports::new().with_transport(Arc::new(GrpcControlLinkTransport));
    let link = prepare_control_link(
        Some(&config),
        ControlLinkOptions::new("core-grpc-1", transports),
        Arc::new(SystemControlLinkDialer),
        budget.clone(),
    )
    .unwrap();
    link.start(MockGrpcHandle).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), verified_rx)
        .await
        .expect("gRPC reverse control verification timed out")
        .unwrap();

    let meta = captured_meta.lock().unwrap().clone();
    assert_eq!(
        meta.get("authorization").map(String::as_str),
        Some("Bearer grpc-token-99")
    );
    assert_eq!(
        meta.get("x-zero-api-id").map(String::as_str),
        Some(zero_api::API_ID)
    );
    assert_eq!(
        meta.get("x-zero-version").map(String::as_str),
        Some(zero_api::KERNEL_VERSION)
    );
    assert_eq!(
        meta.get("x-zero-core-instance-id").map(String::as_str),
        Some("core-grpc-1")
    );
    assert_eq!(
        meta.get("x-zero-source-id").map(String::as_str),
        Some("node-jp-1")
    );
    assert_eq!(meta.get("x-region").map(String::as_str), Some("tokyo"));

    budget.close_admission();
    link.shutdown().await.unwrap();
    assert!(link.retirement_complete());
    budget.confirm_released().unwrap();

    let _ = server_stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
}
