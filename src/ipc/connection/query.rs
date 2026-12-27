//! Config/policy queries serialize their actual borrowed Engine generation.
use super::*;
pub(super) fn light(request: &zero_api::QueryRequest) -> bool {
    matches!(
        request,
        zero_api::QueryRequest::Health(_) | zero_api::QueryRequest::TunStatus(_)
    )
}

pub(super) fn class(request: &zero_api::QueryRequest) -> &'static str {
    match request {
        zero_api::QueryRequest::Health(_) => "health",
        zero_api::QueryRequest::TunStatus(_) => "tun",
        zero_api::QueryRequest::Runtime(_) => "runtime",
        zero_api::QueryRequest::Diagnostics(_) => "diagnostics",
        _ => "snapshot",
    }
}

pub(super) fn handles(request: &zero_api::QueryRequest) -> bool {
    matches!(
        request,
        zero_api::QueryRequest::Config(_)
            | zero_api::QueryRequest::Policies(_)
            | zero_api::QueryRequest::Policy(_)
            | zero_api::QueryRequest::Runtime(_)
            | zero_api::QueryRequest::PrincipalFlows(_)
            | zero_api::QueryRequest::Principals(_)
            | zero_api::QueryRequest::Sinks(_)
            | zero_api::QueryRequest::Stats(_)
            | zero_api::QueryRequest::DeviceLoad(_)
            | zero_api::QueryRequest::RecentDnsQueries(_)
            | zero_api::QueryRequest::Diagnostics(_)
            | zero_api::QueryRequest::ActiveFlows(_)
            | zero_api::QueryRequest::RecentFlows(_)
            | zero_api::QueryRequest::Flow(_)
            | zero_api::QueryRequest::TrafficStat(_)
            | zero_api::QueryRequest::TrafficStats(_)
            | zero_api::QueryRequest::PacketRoutes(_)
            | zero_api::QueryRequest::PacketRoute(_)
            | zero_api::QueryRequest::TunStatus(_)
            | zero_api::QueryRequest::Health(_)
            | zero_api::QueryRequest::Endpoints(_)
            | zero_api::QueryRequest::Endpoint(_)
            | zero_api::QueryRequest::EndpointDetails(_)
            | zero_api::QueryRequest::Capabilities(_)
    )
}
pub(super) fn prepare(
    handle: &ProxyHandle,
    request: &zero_api::QueryRequest,
    id: Option<serde_json::Value>,
    budget: &Arc<ControlBudget>,
) -> io::Result<super::super::owner::EncodedResponse> {
    // Declared before every borrowed guard: refund notifications, including
    // serialization failure/panic, can only run after all Engine locks leave.
    prepare_original(handle, request, id, budget).map_err(input::budget)
}
fn prepare_original(
    handle: &ProxyHandle,
    request: &zero_api::QueryRequest,
    id: Option<serde_json::Value>,
    budget: &Arc<ControlBudget>,
) -> io::Result<super::super::owner::EncodedResponse> {
    if endpoint::handles(request) {
        return endpoint::prepare(handle, request, id, budget);
    }
    if matches!(
        request,
        zero_api::QueryRequest::TunStatus(_)
            | zero_api::QueryRequest::Health(_)
            | zero_api::QueryRequest::Diagnostics(_)
            | zero_api::QueryRequest::Capabilities(_)
    ) {
        return proxy::prepare(handle, request, id, budget);
    }
    if matches!(
        request,
        zero_api::QueryRequest::TrafficStat(_) | zero_api::QueryRequest::TrafficStats(_)
    ) {
        return traffic::prepare(handle, request, id, budget);
    }
    if !matches!(
        request,
        zero_api::QueryRequest::Config(_)
            | zero_api::QueryRequest::Policies(_)
            | zero_api::QueryRequest::Policy(_)
    ) {
        return runtime::prepare(handle, request, id, budget);
    }
    let mut storage = None;
    let bytes = {
        let snapshot = handle.engine_handle().inner().runtime_snapshot();
        let selected = snapshot
            .control_config_query(request)
            .expect("selected Engine query");
        match selected {
            Ok(view) => super::super::owner::encode_snapshot(
                &ApiResponse::ok_with_id(id, view),
                budget,
                &mut storage,
            ),
            Err(missing) => {
                let message = missing.message();
                super::super::owner::encode_snapshot(
                    &super::super::owner::BorrowedMessageResponse::new(
                        id.as_ref(),
                        zero_api::ApiErrorCode::NotFound,
                        &message,
                    ),
                    budget,
                    &mut storage,
                )
            }
        }
    }?;
    Ok(super::super::owner::EncodedResponse::new(
        bytes,
        storage.take().expect("same encoded response storage"),
    ))
}

#[cfg(test)]
mod tests;

mod runtime;

mod traffic;

mod proxy;

mod endpoint;

pub(super) async fn respond<W: tokio::io::AsyncWrite + Unpin>(
    request: zero_api::QueryRequest,
    id: Option<serde_json::Value>,
    auth_ctx: &AuthContext,
    handle: &ProxyHandle,
    budget: &Arc<ControlBudget>,
    writer: &Arc<TokioMutex<BufWriter<W>>>,
    stop: &CancellationToken,
) -> io::Result<()> {
    let required = request.required_permission();
    if !auth_ctx.allows(required) {
        let error = zero_api::ApiError::permission_denied(required);
        let resp = super::super::owner::BorrowedErrorResponse::new(id.as_ref(), &error);
        frames::write_response_until(writer, &resp, budget, stop).await?;
        return Ok(());
    }
    if handles(&request) {
        let response = if light(&request) {
            prepare(handle, &request, id, budget)?
        } else {
            let _id_credit = budget
                .reserve(ControlCharge::RequestBytes(
                    super::super::owner::request_json::clone_id(&id)?,
                ))
                .map_err(input::budget)?;
            let prepared = budget
                .try_snapshot()
                .map_err(input::budget)
                .and_then(|_slot| prepare(handle, &request, id.clone(), budget));
            match prepared {
                Ok(response) => response,
                Err(e) if input::is_invalid_input_frame(&e) => {
                    let resp = ipc_error(
                        id,
                        "resource_exhausted",
                        "IPC snapshot execution or response budget exhausted",
                    );
                    return frames::write_response_until(writer, &resp, budget, stop).await;
                }
                Err(e) => return Err(e),
            }
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => {},
            result = async {
                let mut writer = timing::lock(writer).await;
                timing::write(&mut *writer, response.bytes(), budget, stop).await
            } => result?,
        }
    } else {
        match handle.query(request) {
            Ok(query_resp) => {
                let resp = ApiResponse::ok_with_id(id, query_resp);
                frames::write_response_until(writer, &resp, budget, stop).await?;
            }
            Err(error) => {
                let resp = super::super::owner::BorrowedErrorResponse::new(id.as_ref(), &error);
                frames::write_response_until(writer, &resp, budget, stop).await?;
            }
        }
    }
    Ok(())
}
