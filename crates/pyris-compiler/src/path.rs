//! Hono-compatible URL path pattern parser and matcher utilities.

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PathSegment {
    /// Exact literal segment, e.g. `users` in `/users`.
    Static(String),
    /// Named parameter segment, e.g. `:id`, `:id{[0-9]+}`, `:id?`.
    Param {
        name: String,
        regex: Option<String>,
        optional: bool,
    },
    /// Compound segment mixing literals and one or more `:param` placeholders,
    /// e.g. `:name.:ext` or `item-:id{[0-9]+}`.
    Compound {
        regex: String,
        param_names: Vec<String>,
        param_regexes: Vec<Option<String>>,
    },
    /// Wildcard segment `*` matching remaining path segments.
    Wildcard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPath {
    pub raw: String,
    pub segments: Vec<PathSegment>,
    pub has_trailing_slash: bool,
}

impl ParsedPath {
    /// Returns true if the path consists solely of static literal segments.
    pub fn is_static(&self) -> bool {
        self.segments
            .iter()
            .all(|seg| matches!(seg, PathSegment::Static(_)))
    }

    /// Returns true if this path pattern can match a given concrete static/dynamic route path
    /// as a middleware scope (e.g. `*`, `/*`, `/api/*`, `/users/:id`).
    pub fn matches_route_pattern(&self, target: &ParsedPath) -> bool {
        if self.raw == "*" || self.raw == "/*" {
            return true;
        }
        match_segments(&self.segments, &target.segments)
    }
}

fn match_segments(pattern: &[PathSegment], target: &[PathSegment]) -> bool {
    match (pattern.first(), target.first()) {
        (None, None) => true,
        (Some(PathSegment::Wildcard), _) => true,
        (Some(PathSegment::Param { optional: true, .. }), None) => {
            match_segments(&pattern[1..], target)
        }
        (None, Some(_)) => false,
        (Some(_), None) => false,
        (Some(p), Some(t)) => {
            let head_compatible = match (p, t) {
                (PathSegment::Static(a), PathSegment::Static(b)) => a == b,
                (PathSegment::Static(_), PathSegment::Param { .. }) => true,
                (PathSegment::Static(_), PathSegment::Compound { .. }) => true,
                (PathSegment::Static(_), PathSegment::Wildcard) => true,
                (PathSegment::Param { .. }, _) => true,
                (PathSegment::Compound { .. }, _) => true,
                (PathSegment::Wildcard, _) => true,
            };
            if !head_compatible {
                return false;
            }
            if matches!(t, PathSegment::Wildcard) {
                return true;
            }
            match_segments(&pattern[1..], &target[1..])
        }
    }
}

/// Join a base path and a child path following Hono's `basePath` / `route` conventions.
pub fn join_paths(base: &str, child: &str) -> String {
    if base.is_empty() || base == "/" {
        return normalize_leading_slash(child);
    }
    if child.is_empty() || child == "/" {
        return normalize_leading_slash(base);
    }
    let b = base.trim_end_matches('/');
    let c = child.trim_start_matches('/');
    let joined = format!("{b}/{c}");
    normalize_leading_slash(&joined)
}

fn normalize_leading_slash(path: &str) -> String {
    if path == "*" {
        return "*".to_string();
    }
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// Parse a Hono route path pattern into typed segments.
pub fn parse_path(raw: &str) -> Result<ParsedPath, String> {
    if raw.is_empty() {
        return Ok(ParsedPath {
            raw: "/".to_string(),
            segments: Vec::new(),
            has_trailing_slash: false,
        });
    }
    if raw == "*" {
        return Ok(ParsedPath {
            raw: "*".to_string(),
            segments: vec![PathSegment::Wildcard],
            has_trailing_slash: false,
        });
    }

    let normalized = normalize_leading_slash(raw);
    let has_trailing_slash = normalized.len() > 1 && normalized.ends_with('/');
    let trimmed = if has_trailing_slash {
        &normalized[1..normalized.len() - 1]
    } else {
        &normalized[1..]
    };

    if trimmed.is_empty() {
        return Ok(ParsedPath {
            raw: "/".to_string(),
            segments: Vec::new(),
            has_trailing_slash: false,
        });
    }

    let mut segments = Vec::new();
    for part in split_segments(trimmed)? {
        if part == "*" {
            segments.push(PathSegment::Wildcard);
        } else if part.contains(':') {
            segments.push(parse_param_or_compound_segment(part)?);
        } else {
            segments.push(PathSegment::Static(part.to_string()));
        }
    }

    Ok(ParsedPath {
        raw: normalized,
        segments,
        has_trailing_slash,
    })
}

/// Split path on `/` while respecting `{...}` regex blocks that may contain slashes.
fn split_segments(input: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut brace_depth: usize = 0;
    let mut start = 0;

    for (idx, ch) in input.char_indices() {
        match ch {
            '{' => brace_depth += 1,
            '}' => {
                if brace_depth == 0 {
                    return Err(format!("Unmatched `}}` in path pattern `/{input}`"));
                }
                brace_depth -= 1;
            }
            '/' if brace_depth == 0 => {
                if idx > start {
                    parts.push(&input[start..idx]);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }

    if brace_depth != 0 {
        return Err(format!("Unclosed `{{` in path pattern `/{input}`"));
    }

    if start < input.len() {
        parts.push(&input[start..]);
    }

    Ok(parts)
}

fn parse_param_or_compound_segment(part: &str) -> Result<PathSegment, String> {
    // Simple full-segment `:name`, `:name?`, or `:name{regex}`
    if let Some(rest) = part.strip_prefix(':') {
        if !rest.contains(':') {
            // Check if there are trailing literals outside `{...}` (e.g. `:id.json`)
            let has_trailing_lit = if rest.contains('{') {
                if let Some(close) = rest.rfind('}') {
                    let after = &rest[close + 1..];
                    !after.is_empty() && after != "?"
                } else {
                    false
                }
            } else {
                let without_opt = rest.strip_suffix('?').unwrap_or(rest);
                without_opt
                    .chars()
                    .any(|c| !(c.is_ascii_alphanumeric() || c == '_'))
            };
            if !has_trailing_lit {
                return parse_param_segment(rest);
            }
        }
    }

    // Compound segment: e.g. `:name.:ext`, `item-:id{[0-9]+}`, `:id.json`
    let bytes = part.as_bytes();
    let mut i = 0;
    let mut regex = String::new();
    let mut param_names = Vec::new();
    let mut param_regexes = Vec::new();

    while i < bytes.len() {
        if bytes[i] == b':' {
            i += 1;
            let name_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
            {
                i += 1;
            }
            if i == name_start {
                return Err(format!("Empty parameter name in segment `{part}`"));
            }
            let name = &part[name_start..i];
            param_names.push(name.to_string());

            if i < bytes.len() && bytes[i] == b'{' {
                i += 1;
                let re_start = i;
                let mut depth = 1usize;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'{' {
                        depth += 1;
                    } else if bytes[i] == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
                if depth != 0 {
                    return Err(format!("Unclosed `{{` in segment `{part}`"));
                }
                let re_body = &part[re_start..i];
                i += 1; // skip '}'
                param_regexes.push(Some(re_body.to_string()));
                regex.push('(');
                regex.push_str(re_body);
                regex.push(')');
            } else {
                param_regexes.push(None);
                regex.push_str("([^/]+)");
            }
        } else {
            let ch = part[i..].chars().next().unwrap();
            if matches!(
                ch,
                '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
            ) {
                regex.push('\\');
            }
            regex.push(ch);
            i += ch.len_utf8();
        }
    }

    Ok(PathSegment::Compound {
        regex,
        param_names,
        param_regexes,
    })
}

fn parse_param_segment(rest: &str) -> Result<PathSegment, String> {
    if rest.is_empty() {
        return Err("Empty parameter name after `:`".to_string());
    }

    let (without_opt, optional) = match rest.strip_suffix('?') {
        Some(s) => (s, true),
        None => (rest, false),
    };

    if let Some(open_idx) = without_opt.find('{') {
        if !without_opt.ends_with('}') {
            return Err(format!(
                "Invalid regex constraint in parameter `:{rest}`"
            ));
        }
        let name = &without_opt[..open_idx];
        let regex = &without_opt[open_idx + 1..without_opt.len() - 1];
        if name.is_empty() || regex.is_empty() {
            return Err(format!(
                "Parameter name and regex constraint cannot be empty in `:{rest}`"
            ));
        }
        Ok(PathSegment::Param {
            name: name.to_string(),
            regex: Some(regex.to_string()),
            optional,
        })
    } else {
        Ok(PathSegment::Param {
            name: without_opt.to_string(),
            regex: None,
            optional,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_static_and_root_paths() {
        let root = parse_path("/").unwrap();
        assert!(root.is_static());
        assert!(root.segments.is_empty());

        let users = parse_path("/api/v1/users").unwrap();
        assert!(users.is_static());
        assert_eq!(
            users.segments,
            vec![
                PathSegment::Static("api".into()),
                PathSegment::Static("v1".into()),
                PathSegment::Static("users".into()),
            ]
        );
    }

    #[test]
    fn parses_params_regex_optional_and_wildcard() {
        let p = parse_path("/posts/:id{[0-9]+}/comments/:cid?").unwrap();
        assert!(!p.is_static());
        assert_eq!(
            p.segments,
            vec![
                PathSegment::Static("posts".into()),
                PathSegment::Param {
                    name: "id".into(),
                    regex: Some("[0-9]+".into()),
                    optional: false,
                },
                PathSegment::Static("comments".into()),
                PathSegment::Param {
                    name: "cid".into(),
                    regex: None,
                    optional: true,
                },
            ]
        );

        let w = parse_path("/static/*").unwrap();
        assert_eq!(
            w.segments,
            vec![PathSegment::Static("static".into()), PathSegment::Wildcard]
        );
    }

    #[test]
    fn joins_paths_correctly() {
        assert_eq!(join_paths("/api", "/users"), "/api/users");
        assert_eq!(join_paths("/api/", "/users"), "/api/users");
        assert_eq!(join_paths("/api", "/"), "/api");
        assert_eq!(join_paths("/", "/users"), "/users");
    }

    #[test]
    fn middleware_matching_works() {
        let mw_all = parse_path("*").unwrap();
        let mw_api = parse_path("/api/*").unwrap();
        let r_api_user = parse_path("/api/users/:id").unwrap();
        let r_health = parse_path("/health").unwrap();

        assert!(mw_all.matches_route_pattern(&r_api_user));
        assert!(mw_all.matches_route_pattern(&r_health));
        assert!(mw_api.matches_route_pattern(&r_api_user));
        assert!(!mw_api.matches_route_pattern(&r_health));
    }
}
