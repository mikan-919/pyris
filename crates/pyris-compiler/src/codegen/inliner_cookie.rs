//! Compile-time cookie name/prefix/attribute serialization matching Hono v5 `hono/cookie`.

fn encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.as_bytes() {
        let keep = matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'_'
                | b'.'
                | b'!'
                | b'~'
                | b'*'
                | b'\''
                | b'('
                | b')'
        );
        if keep {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~'
            )
        })
}

/// Compile-time cookie name/prefix/attribute serializer matching Hono v5 `hono/cookie`.
pub(super) fn serialize_static_cookie_parts(
    name: &str,
    opt_arg: Option<&oxc_ast::ast::Argument<'_>>,
    is_delete: bool,
) -> Option<(String, String)> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    if !is_valid_cookie_name(name) {
        return None;
    }
    let mut prefix: Option<String> = None;
    let mut path: Option<String> = Some("/".to_string());
    let mut domain: Option<String> = None;
    let mut max_age: Option<i64> = if is_delete { Some(0) } else { None };
    let mut http_only = false;
    let mut secure = false;
    let mut same_site: Option<&'static str> = None;
    let mut priority: Option<&'static str> = None;
    let mut partitioned = false;

    if let Some(arg) = opt_arg {
        let Expression::ObjectExpression(obj) = arg.as_expression()? else {
            return None;
        };
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return None;
            };
            if p.shorthand {
                return None;
            }
            let key = match &p.key {
                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                    s.value.as_str()?
                }
                _ => return None,
            };
            match key {
                "prefix" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    let v = s.value.as_str()?;
                    if v != "secure" && v != "host" {
                        return None;
                    }
                    prefix = Some(v.to_string());
                }
                "path" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    let v = s.value.as_str()?;
                    path = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                }
                "domain" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    let v = s.value.as_str()?;
                    domain = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                }
                "maxAge" => {
                    let Expression::NumericLiteral(n) = &p.value else {
                        return None;
                    };
                    if !n.value.is_finite() || n.value < 0.0 || n.value > 34560000.0 {
                        return None;
                    }
                    if !is_delete {
                        max_age = Some(n.value.floor() as i64);
                    }
                }
                "httpOnly" => {
                    let Expression::BooleanLiteral(b) = &p.value else {
                        return None;
                    };
                    http_only = b.value;
                }
                "secure" => {
                    let Expression::BooleanLiteral(b) = &p.value else {
                        return None;
                    };
                    secure = b.value;
                }
                "sameSite" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    same_site = match s.value.as_str()?.to_ascii_lowercase().as_str() {
                        "strict" => Some("Strict"),
                        "lax" => Some("Lax"),
                        "none" => Some("None"),
                        _ => return None,
                    };
                }
                "priority" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    priority = match s.value.as_str()?.to_ascii_lowercase().as_str() {
                        "low" => Some("Low"),
                        "medium" => Some("Medium"),
                        "high" => Some("High"),
                        _ => return None,
                    };
                }
                "partitioned" => {
                    let Expression::BooleanLiteral(b) = &p.value else {
                        return None;
                    };
                    partitioned = b.value;
                }
                // Any other option (e.g. `expires: new Date(...)`) bails out safely
                _ => return None,
            }
        }
    }

    let final_name = match prefix.as_deref() {
        Some("secure") => {
            secure = true;
            format!("__Secure-{name}")
        }
        Some("host") => {
            path = Some("/".to_string());
            secure = true;
            domain = None;
            format!("__Host-{name}")
        }
        _ => name.to_string(),
    };
    if final_name.to_ascii_lowercase().starts_with("__secure-") && !secure {
        return None;
    }
    if final_name.to_ascii_lowercase().starts_with("__host-")
        && (!secure || domain.is_some() || path.as_deref() != Some("/"))
    {
        return None;
    }
    if partitioned && !secure {
        return None;
    }

    let mut attrs = String::new();
    if let Some(ma) = max_age {
        attrs.push_str(&format!("; Max-Age={ma}"));
    }
    if let Some(d) = domain {
        attrs.push_str(&format!("; Domain={d}"));
    }
    if let Some(p) = path {
        attrs.push_str(&format!("; Path={p}"));
    }
    if http_only {
        attrs.push_str("; HttpOnly");
    }
    if secure {
        attrs.push_str("; Secure");
    }
    if let Some(ss) = same_site {
        attrs.push_str(&format!("; SameSite={ss}"));
    }
    if let Some(pr) = priority {
        attrs.push_str(&format!("; Priority={pr}"));
    }
    if partitioned {
        attrs.push_str("; Partitioned");
    }
    Some((final_name, attrs))
}

/// Compile-time serializer matching Hono v5 `hono/cookie` (`generateCookie` + `serialize`).
pub(super) fn serialize_static_cookie(
    name: &str,
    value: &str,
    opt_arg: Option<&oxc_ast::ast::Argument<'_>>,
    is_delete: bool,
) -> Option<String> {
    let (final_name, attrs) = serialize_static_cookie_parts(name, opt_arg, is_delete)?;
    Some(format!("{final_name}={}{attrs}", encode_uri_component(value)))
}
