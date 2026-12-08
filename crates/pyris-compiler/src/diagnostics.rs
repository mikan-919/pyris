//! Structured compile-time diagnostics for Pyris.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
    pub span: Option<(u32, u32)>,
}

impl Diagnostic {
    pub fn warning(code: &'static str, message: impl Into<String>, span: Option<(u32, u32)>) -> Self {
        Self {
            code,
            severity: Severity::Warning,
            message: message.into(),
            span,
        }
    }

    pub fn error(code: &'static str, message: impl Into<String>, span: Option<(u32, u32)>) -> Self {
        Self {
            code,
            severity: Severity::Error,
            message: message.into(),
            span,
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.severity {
            Severity::Warning => "warning",
            Severity::Error => "error",
        };
        if let Some((start, end)) = self.span {
            write!(f, "{level}[{}] ({start}..{end}): {}", self.code, self.message)
        } else {
            write!(f, "{level}[{}]: {}", self.code, self.message)
        }
    }
}
