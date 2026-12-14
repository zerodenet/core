//! Original serde decoders for inputs the borrowed RawValue reader rejects.
use super::*;

pub(super) enum OwnedReply {
    Json(Value),
    Response(zero_api::RawResponse),
}
impl OwnedReply {
    pub(super) fn result(&self) -> Option<&Value> {
        match self {
            Self::Json(value) => value.get("result").filter(|value| !value.is_null()),
            Self::Response(response) => response.result.as_ref(),
        }
    }
    pub(super) fn ok(&self) -> Option<bool> {
        match self {
            Self::Json(value) => value.get("ok").and_then(Value::as_bool),
            Self::Response(response) => Some(response.ok),
        }
    }
    pub(super) fn error_message(&self) -> Option<&str> {
        match self {
            Self::Json(value) => value.get("error")?.get("message")?.as_str(),
            Self::Response(response) => response.error.as_ref().map(|error| error.message.as_str()),
        }
    }
    pub(super) fn write(
        &self,
        output: &mut impl io::Write,
        pretty: bool,
        result_only: bool,
        bytes: &[u8],
        book: &Arc<ControlBudget>,
    ) -> io::Result<bool> {
        if result_only {
            if let Some(value) = self.result() {
                format::write(output, value, pretty)?;
                return Ok(true);
            }
            return Ok(false);
        }
        match self {
            Self::Json(value) => format::write(output, value, pretty)?,
            Self::Response(_) => {
                // The full wire includes unknown fields discarded by RawResponse.
                let value =
                    semantic::decode_owned::<Value>(bytes, book, semantic::Memory::Response)?;
                format::write(output, &value.value, pretty)?;
            }
        }
        Ok(true)
    }
}

pub(super) fn owned_json(bytes: &[u8], book: &Arc<ControlBudget>) -> io::Result<Guard<OwnedReply>> {
    let decoded = semantic::decode_owned(bytes, book, semantic::Memory::Response)?;
    Ok(Guard {
        value: OwnedReply::Json(decoded.value),
        _credit: decoded._credit,
    })
}

pub(super) fn owned_response(
    bytes: &[u8],
    book: &Arc<ControlBudget>,
) -> io::Result<Guard<OwnedReply>> {
    let decoded = semantic::decode_owned(bytes, book, semantic::Memory::Response)?;
    Ok(Guard {
        value: OwnedReply::Response(decoded.value),
        _credit: decoded._credit,
    })
}
