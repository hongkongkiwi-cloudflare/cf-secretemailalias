#![allow(dead_code)]

use serde_json::json;
use worker::{Response, Result};

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
    pub field: Option<String>,
}

pub type ApiResult<T> = std::result::Result<T, ApiError>;

impl ApiError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        ApiError {
            status,
            message: message.into(),
            field: None,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, message)
    }

    pub fn precondition_failed(message: impl Into<String>) -> Self {
        Self::new(412, message)
    }

    pub fn unprocessable(message: impl Into<String>, field: impl Into<String>) -> Self {
        ApiError {
            status: 422,
            message: message.into(),
            field: Some(field.into()),
        }
    }

    pub fn too_many(message: impl Into<String>) -> Self {
        Self::new(429, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, message)
    }

    pub fn is_unique_violation(&self) -> bool {
        self.status == 500
            && (self.message.contains("UNIQUE constraint failed")
                || self.message.contains("constraint failed"))
    }

    pub fn to_response(&self) -> Response {
        let mut body = json!({
            "error": self.message,
            "message": self.message,
        });
        if let Some(field) = &self.field {
            body["errors"] = json!({ field: [self.message] });
        }
        match Response::from_json(&body) {
            Ok(resp) => resp.with_status(self.status),
            Err(_) => Response::error(&self.message, self.status)
                .unwrap_or_else(|_| Response::empty().unwrap()),
        }
    }
}

impl From<worker::Error> for ApiError {
    fn from(err: worker::Error) -> Self {
        ApiError::internal(err.to_string())
    }
}

impl From<Result<Response>> for ApiError {
    fn from(value: Result<Response>) -> Self {
        match value {
            Ok(_) => ApiError::internal("unexpected response conversion"),
            Err(err) => ApiError::from(err),
        }
    }
}

pub fn json_response(status: u16, body: &serde_json::Value) -> Response {
    match Response::from_json(body) {
        Ok(resp) => resp.with_status(status),
        Err(err) => {
            Response::error(err.to_string(), 500).unwrap_or_else(|_| Response::empty().unwrap())
        }
    }
}

pub fn empty_response(status: u16) -> Response {
    Response::empty()
        .unwrap_or_else(|_| Response::ok("").unwrap())
        .with_status(status)
}
