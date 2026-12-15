//! Compile-time Segment Trie builder and zero-allocation JS dispatcher emitter.
//!
//! Compiles arbitrarily many dynamic routes (100+ routes) into O(depth) nested
//! `switch` + `indexOf("/", pos)` + radix-compressed `startsWith` decision trees
//! with zero array allocations.

use std::collections::{BTreeMap, HashMap};

use crate::path::PathSegment;

/// Built-in inline character-class predicates that replace `RegExp.prototype.test`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InlineCharClass {
    Digits,   // [0-9]+ | \d+
    Hex,      // [0-9a-fA-F]+
    HexLower, // [0-9a-f]+
    Slug,     // [a-z0-9-]+
    Word,     // \w+ | [a-zA-Z0-9_]+
}

impl InlineCharClass {
    pub fn helper_name(self) -> &'static str {
        match self {
            InlineCharClass::Digits => "__pyris_is_digits",
            InlineCharClass::Hex => "__pyris_is_hex",
            InlineCharClass::HexLower => "__pyris_is_hex_lower",
            InlineCharClass::Slug => "__pyris_is_slug",
            InlineCharClass::Word => "__pyris_is_word",
        }
    }
}

/// Detect whether a route param regex can be compiled to a zero-RegExp inline char-code loop.
pub fn match_inline_char_class(re: &str) -> Option<InlineCharClass> {
    match re {
        "[0-9]+" | "\\d+" => Some(InlineCharClass::Digits),
        "[0-9a-fA-F]+" => Some(InlineCharClass::Hex),
        "[0-9a-f]+" => Some(InlineCharClass::HexLower),
        "[a-z0-9-]+" => Some(InlineCharClass::Slug),
        "\\w+" | "[a-zA-Z0-9_]+" => Some(InlineCharClass::Word),
        _ => None,
    }
}

/// Check whether a route param regex guarantees no `%`, `"`, `\`, or control chars,
/// allowing both `decodeURIComponent` and JSON string escaping to be skipped safely.
pub fn is_safe_raw_regex(re: &str) -> bool {
    match_inline_char_class(re).is_some()
        || matches!(
            re,
            "[a-z]+"
                | "[A-Z]+"
                | "[a-zA-Z]+"
                | "[a-z0-9]+"
                | "[a-zA-Z0-9]+"
                | "[a-zA-Z0-9_-]+"
                | "[a-z0-9_-]+"
        )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamConstraint {
    None,
    InlineClass(InlineCharClass),
    Regex { idx: usize, safe_raw: bool },
}

impl ParamConstraint {
    pub fn is_safe_raw(&self) -> bool {
        match self {
            ParamConstraint::None => false,
            ParamConstraint::InlineClass(_) => true,
            ParamConstraint::Regex { safe_raw, .. } => *safe_raw,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrieParam {
    pub name: String,
    pub expr: String,
    pub safe_raw: bool,
}

#[derive(Debug, Clone)]
pub struct TrieRoute {
    pub order: usize,
    pub chain: Vec<String>,
    pub head_aware: bool,
    pub route_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ParamBranch {
    pub param_name: String,
    pub constraint: ParamConstraint,
    pub child: TrieNode,
}

#[derive(Debug, Clone)]
pub struct CompoundBranch {
    pub param_names: Vec<String>,
    pub param_safe_raw: Vec<bool>,
    pub regex_idx: usize,
    pub child: TrieNode,
}

#[derive(Debug, Clone, Default)]
pub struct TrieNode {
    pub static_children: BTreeMap<String, TrieNode>,
    pub compound_children: Vec<CompoundBranch>,
    pub param_children: Vec<ParamBranch>,
    pub wildcard_routes: Vec<TrieRoute>,
    pub terminal_routes: Vec<TrieRoute>,
}

impl TrieNode {
    /// Insert a dynamic route into the Segment Trie.
    /// Optional parameters (`:param?`) are expanded into both present and omitted branches
    /// so runtime matching requires zero special-case branching.
    pub fn insert(
        &mut self,
        segments: &[PathSegment],
        route: TrieRoute,
        regex_map: &HashMap<String, usize>,
    ) {
        if segments.is_empty() {
            self.terminal_routes.push(route);
            return;
        }

        match &segments[0] {
            PathSegment::Static(lit) => {
                let child = self.static_children.entry(lit.clone()).or_default();
                child.insert(&segments[1..], route, regex_map);
            }
            PathSegment::Param {
                name,
                regex,
                optional,
            } => {
                // Branch A: segment present (inserted first so left-to-right greedy order matches Hono)
                let constraint = match regex {
                    Some(r) => {
                        if let Some(cls) = match_inline_char_class(r) {
                            ParamConstraint::InlineClass(cls)
                        } else {
                            ParamConstraint::Regex {
                                idx: regex_map[r],
                                safe_raw: is_safe_raw_regex(r),
                            }
                        }
                    }
                    None => ParamConstraint::None,
                };
                let is_unconstrained = constraint == ParamConstraint::None;
                if let Some(existing) = self
                    .param_children
                    .iter_mut()
                    .find(|b| b.param_name == *name && b.constraint == constraint)
                {
                    existing
                        .child
                        .insert(&segments[1..], route.clone(), regex_map);
                } else {
                    let mut child = TrieNode::default();
                    child.insert(&segments[1..], route.clone(), regex_map);
                    self.param_children.push(ParamBranch {
                        param_name: name.clone(),
                        constraint,
                        child,
                    });
                }
                // Branch B: optional segment omitted
                if *optional {
                    // Round 52: When this optional param is unconstrained, any match where
                    // this param is omitted and a subsequent optional param in the same run
                    // is present is strictly shadowed by Branch A (left-to-right greedy).
                    // Skipping consecutive optional params eliminates unreachable dead branches
                    // and reduces 2^k blowup on chained optional params to O(k).
                    let mut skip = 1;
                    if is_unconstrained {
                        while let Some(PathSegment::Param { optional: true, .. }) =
                            segments.get(skip)
                        {
                            skip += 1;
                        }
                    }
                    self.insert(&segments[skip..], route, regex_map);
                }
            }
            PathSegment::Compound {
                regex,
                param_names,
                param_regexes,
            } => {
                let regex_idx = regex_map[regex];
                let param_safe_raw: Vec<bool> = param_regexes
                    .iter()
                    .map(|r| r.as_deref().is_some_and(is_safe_raw_regex))
                    .collect();
                if let Some(existing) = self
                    .compound_children
                    .iter_mut()
                    .find(|b| b.regex_idx == regex_idx && b.param_names == *param_names)
                {
                    existing.child.insert(&segments[1..], route, regex_map);
                } else {
                    let mut child = TrieNode::default();
                    child.insert(&segments[1..], route, regex_map);
                    self.compound_children.push(CompoundBranch {
                        param_names: param_names.clone(),
                        param_safe_raw,
                        regex_idx,
                        child,
                    });
                }
            }
            PathSegment::Wildcard => {
                self.wildcard_routes.push(route);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.static_children.is_empty()
            && self.compound_children.is_empty()
            && self.param_children.is_empty()
            && self.wildcard_routes.is_empty()
            && self.terminal_routes.is_empty()
    }

    fn has_children(&self) -> bool {
        !self.static_children.is_empty()
            || !self.compound_children.is_empty()
            || !self.param_children.is_empty()
    }

    fn is_terminal_only(&self) -> bool {
        !self.has_children() && self.wildcard_routes.is_empty() && !self.terminal_routes.is_empty()
    }
}

/// Emit zero-allocation `indexOf` + `switch` + radix `startsWith` JS code for a compiled Segment Trie.
pub fn emit_trie(
    out: &mut String,
    node: &TrieNode,
    indent: &str,
    emit_leaf: &mut dyn FnMut(&mut String, &str, &TrieRoute, &[TrieParam]),
) {
    if node.is_empty() {
        return;
    }
    let mut params: Vec<TrieParam> = Vec::new();
    let mut deferred_slices: Vec<(String, String)> = Vec::new();
    emit_node(
        out,
        node,
        0,
        "1",
        true,
        false,
        indent,
        &mut params,
        &mut deferred_slices,
        emit_leaf,
    );
}

fn emit_leaf_with_deferred(
    out: &mut String,
    indent: &str,
    route: &TrieRoute,
    params: &[TrieParam],
    deferred_slices: &[(String, String)],
    emit_leaf: &mut dyn FnMut(&mut String, &str, &TrieRoute, &[TrieParam]),
) {
    if deferred_slices.is_empty() {
        emit_leaf(out, indent, route, params);
        return;
    }
    let mut leaf_buf = String::new();
    emit_leaf(&mut leaf_buf, indent, route, params);
    for (var_name, slice_expr) in deferred_slices {
        if leaf_buf.contains(var_name.as_str()) {
            out.push_str(&format!("{indent}const {var_name} = {slice_expr};\n"));
        }
    }
    out.push_str(&leaf_buf);
}

#[allow(clippy::too_many_arguments)]
fn emit_node(
    out: &mut String,
    node: &TrieNode,
    depth: usize,
    pos_expr: &str,
    pos_known_valid: bool,
    skip_terminal: bool,
    indent: &str,
    params: &mut Vec<TrieParam>,
    deferred_slices: &mut Vec<(String, String)>,
    emit_leaf: &mut dyn FnMut(&mut String, &str, &TrieRoute, &[TrieParam]),
) {
    let has_children = node.has_children();
    let has_terminal = !skip_terminal && !node.terminal_routes.is_empty();
    // Round 35: When `pos_expr` is `(__eK + 1)` (the byte right after a verified `'/'` at `__eK`),
    // `pathname.startsWith("foo/", (__eK + 1))` can be emitted as `pathname.startsWith("/foo/", __eK)`
    // with zero runtime addition.
    let slash_base_var: Option<&str> = pos_expr
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(" + 1)"))
        .filter(|base| base.starts_with("__e"));

    // Optimization 2: Radix path compression for single-static-child chains.
    // Eliminates indexOf + slice + switch when only one static segment continues.
    if !has_terminal
        && node.wildcard_routes.is_empty()
        && node.compound_children.is_empty()
        && node.param_children.is_empty()
        && node.static_children.len() == 1
    {
        let mut lits: Vec<&str> = Vec::new();
        let mut cur = node;
        while (lits.is_empty() || cur.terminal_routes.is_empty())
            && cur.wildcard_routes.is_empty()
            && cur.compound_children.is_empty()
            && cur.param_children.is_empty()
            && cur.static_children.len() == 1
        {
            let (lit, next) = cur.static_children.iter().next().unwrap();
            lits.push(lit.as_str());
            cur = next;
        }

        let pos_guard = if pos_known_valid {
            String::new()
        } else {
            format!("{pos_expr} !== -1 && ")
        };

        if cur.is_terminal_only() {
            let joined = lits.join("/");
            let len = joined.encode_utf16().count();
            let target_len = add_offset_expr(pos_expr, len);
            let sw = if let Some(base) = slash_base_var {
                let p = format!("/{joined}");
                format!("pathname.startsWith({p:?}, {base})")
            } else {
                format!("pathname.startsWith({joined:?}, {pos_expr})")
            };
            out.push_str(&format!(
                "{indent}if ({pos_guard}__plen === {target_len} && {sw}) {{\n"
            ));
            emit_leaf_with_deferred(
                out,
                &format!("{indent}  "),
                &cur.terminal_routes[0],
                params,
                deferred_slices,
                emit_leaf,
            );
            out.push_str(&format!("{indent}}}\n"));
            return;
        }

        if cur.terminal_routes.is_empty() && !cur.wildcard_routes.is_empty() && !cur.has_children() {
            // Round 43: Pure-wildcard leaf under a single-static-child chain (e.g. `/legacy/*`).
            // Emits `startsWith("legacy", 1) && (__plen === 7 || pathname.charCodeAt(7) === 47)`
            // with zero `indexOf`, zero `slice`, and zero 1-case `switch`.
            let joined = lits.join("/");
            let len = joined.encode_utf16().count();
            let end_pos = add_offset_expr(pos_expr, len);
            let sw = if let Some(base) = slash_base_var {
                let p = format!("/{joined}");
                format!("pathname.startsWith({p:?}, {base})")
            } else {
                format!("pathname.startsWith({joined:?}, {pos_expr})")
            };
            out.push_str(&format!(
                "{indent}if ({pos_guard}{sw} && (__plen === {end_pos} || pathname.charCodeAt({end_pos}) === 47)) {{\n"
            ));
            emit_leaf_with_deferred(
                out,
                &format!("{indent}  "),
                &cur.wildcard_routes[0],
                params,
                deferred_slices,
                emit_leaf,
            );
            out.push_str(&format!("{indent}}}\n"));
            return;
        }

        if cur.terminal_routes.is_empty() && cur.wildcard_routes.is_empty() && cur.has_children() {
            // Round 41: If the single-static chain lands on a 2-way static prefix split
            // (e.g. `api/` -> `v1/`, `v2/`), flatten into `startsWith("api/v1/") / startsWith("api/v2/")`,
            // saving 1 `startsWith` call and 1 branch on every matching route.
            if cur.compound_children.is_empty()
                && cur.param_children.is_empty()
                && cur.static_children.len() == 2
                && cur.static_children.values().all(|c| {
                    c.terminal_routes.is_empty() && c.wildcard_routes.is_empty() && c.has_children()
                })
            {
                for (i, (child_lit, child)) in cur.static_children.iter().enumerate() {
                    let mut branch_lits = lits.clone();
                    branch_lits.push(child_lit.as_str());
                    let mut bcur = child;
                    while bcur.terminal_routes.is_empty()
                        && bcur.wildcard_routes.is_empty()
                        && bcur.compound_children.is_empty()
                        && bcur.param_children.is_empty()
                        && bcur.static_children.len() == 1
                    {
                        let (next_lit, next_child) = bcur.static_children.iter().next().unwrap();
                        if !next_child.terminal_routes.is_empty()
                            || !next_child.wildcard_routes.is_empty()
                            || !next_child.has_children()
                        {
                            break;
                        }
                        branch_lits.push(next_lit.as_str());
                        bcur = next_child;
                    }
                    let p = format!("{}/", branch_lits.join("/"));
                    let next_pos = add_offset_expr(pos_expr, p.encode_utf16().count());
                    let sw = if let Some(base) = slash_base_var {
                        let p_slash = format!("/{p}");
                        format!("pathname.startsWith({p_slash:?}, {base})")
                    } else {
                        format!("pathname.startsWith({p:?}, {pos_expr})")
                    };
                    if i == 0 {
                        out.push_str(&format!("{indent}if ({pos_guard}{sw}) {{\n"));
                    } else {
                        out.push_str(&format!("{indent}}} else if ({pos_guard}{sw}) {{\n"));
                    }
                    emit_node(
                        out,
                        bcur,
                        depth + branch_lits.len(),
                        &next_pos,
                        true,
                        false,
                        &format!("{indent}  "),
                        params,
                        deferred_slices,
                        emit_leaf,
                    );
                }
                out.push_str(&format!("{indent}}}\n"));
                return;
            }
            let prefix = format!("{}/", lits.join("/"));
            let len = prefix.encode_utf16().count();
            let next_pos = add_offset_expr(pos_expr, len);
            let sw = if let Some(base) = slash_base_var {
                let p = format!("/{prefix}");
                format!("pathname.startsWith({p:?}, {base})")
            } else {
                format!("pathname.startsWith({prefix:?}, {pos_expr})")
            };
            out.push_str(&format!("{indent}if ({pos_guard}{sw}) {{\n"));
            emit_node(
                out,
                cur,
                depth + lits.len(),
                &next_pos,
                true,
                false,
                &format!("{indent}  "),
                params,
                deferred_slices,
                emit_leaf,
            );
            out.push_str(&format!("{indent}}}\n"));
            return;
        }
    }

    // Optimization 12 & 29: Small (2-3 way) static prefix startsWith dispatch.
    // Avoids indexOf + slice + switch when a node splits into 2 or 3 static prefix branches.
    if !has_terminal
        && node.wildcard_routes.is_empty()
        && node.compound_children.is_empty()
        && node.param_children.is_empty()
        && (2..=3).contains(&node.static_children.len())
        && node.static_children.values().all(|c| {
            c.terminal_routes.is_empty() && c.wildcard_routes.is_empty() && c.has_children()
        })
    {
        let pos_guard = if pos_known_valid {
            String::new()
        } else {
            format!("{pos_expr} !== -1 && ")
        };
        for (i, (lit, child)) in node.static_children.iter().enumerate() {
            let mut lits = vec![lit.as_str()];
            let mut cur = child;
            while cur.terminal_routes.is_empty()
                && cur.wildcard_routes.is_empty()
                && cur.compound_children.is_empty()
                && cur.param_children.is_empty()
                && cur.static_children.len() == 1
            {
                let (next_lit, next_child) = cur.static_children.iter().next().unwrap();
                if !next_child.terminal_routes.is_empty()
                    || !next_child.wildcard_routes.is_empty()
                    || !next_child.has_children()
                {
                    break;
                }
                lits.push(next_lit.as_str());
                cur = next_child;
            }
            let p = format!("{}/", lits.join("/"));
            let next_pos = add_offset_expr(pos_expr, p.encode_utf16().count());
            let sw = if let Some(base) = slash_base_var {
                let p_slash = format!("/{p}");
                format!("pathname.startsWith({p_slash:?}, {base})")
            } else {
                format!("pathname.startsWith({p:?}, {pos_expr})")
            };
            if i == 0 {
                out.push_str(&format!("{indent}if ({pos_guard}{sw}) {{\n"));
            } else {
                out.push_str(&format!("{indent}}} else if ({pos_guard}{sw}) {{\n"));
            }
            emit_node(
                out,
                cur,
                depth + lits.len(),
                &next_pos,
                true,
                false,
                &format!("{indent}  "),
                params,
                deferred_slices,
                emit_leaf,
            );
        }
        out.push_str(&format!("{indent}}}\n"));
        return;
    }

    // Round 64: Zero-alloc O(1) integer jump table `switch (pathname.charCodeAt(base))` when all
    // static children at a constant offset have distinct ASCII first bytes (eliminates `indexOf("/")`
    // scan and `pathname.slice()` allocation on every dynamic dispatch and 404).
    if !has_terminal
        && node.wildcard_routes.is_empty()
        && node.compound_children.is_empty()
        && node.param_children.is_empty()
        && node.static_children.len() >= 3
        && (depth == 0 || pos_known_valid)
    {
        if let Ok(base) = pos_expr.parse::<usize>() {
            let mut seen_first: std::collections::HashSet<u8> =
                std::collections::HashSet::with_capacity(node.static_children.len());
            let all_distinct_ascii = node.static_children.iter().all(|(lit, child)| {
                !lit.is_empty()
                    && lit.is_ascii()
                    && seen_first.insert(lit.as_bytes()[0])
                    && (child.wildcard_routes.is_empty()
                        || (child.terminal_routes.is_empty() && !child.has_children()))
            });
            if all_distinct_ascii {
                out.push_str(&format!("{indent}switch (pathname.charCodeAt({base})) {{\n"));
                let case_ind = format!("{indent}  ");
                let body_ind = format!("{indent}    ");
                let inner_ind = format!("{indent}      ");
                for (lit, child) in &node.static_children {
                    let b0 = lit.as_bytes()[0];
                    out.push_str(&format!("{case_ind}case {b0}: {{\n"));
                    let end_len = base + lit.len();
                    let next_pos = (end_len + 1).to_string();
                    let mut case_buf = String::new();
                    if !child.wildcard_routes.is_empty() {
                        // Pure wildcard child (e.g. /static/* matches /static and /static/...)
                        let lit_slash = format!("{lit}/");
                        case_buf.push_str(&format!(
                            "{body_ind}if (pathname.startsWith({lit_slash:?}, {base}) || (__plen === {end_len} && pathname.startsWith({lit:?}, {base}))) {{\n"
                        ));
                        emit_leaf_with_deferred(
                            &mut case_buf,
                            &inner_ind,
                            &child.wildcard_routes[0],
                            params,
                            deferred_slices,
                            emit_leaf,
                        );
                        case_buf.push_str(&format!("{body_ind}}}\n"));
                    } else if !child.terminal_routes.is_empty() {
                        case_buf.push_str(&format!(
                            "{body_ind}if (__plen === {end_len} && pathname.startsWith({lit:?}, {base})) {{\n"
                        ));
                        emit_leaf_with_deferred(
                            &mut case_buf,
                            &inner_ind,
                            &child.terminal_routes[0],
                            params,
                            deferred_slices,
                            emit_leaf,
                        );
                        if child.has_children() {
                            let lit_slash = format!("{lit}/");
                            case_buf.push_str(&format!(
                                "{body_ind}}} else if (pathname.startsWith({lit_slash:?}, {base})) {{\n"
                            ));
                            emit_node(
                                &mut case_buf,
                                child,
                                depth + 1,
                                &next_pos,
                                true,
                                true,
                                &inner_ind,
                                params,
                                deferred_slices,
                                emit_leaf,
                            );
                        }
                        case_buf.push_str(&format!("{body_ind}}}\n"));
                    } else {
                        // Children-only: collapse single-child static chains
                        let mut lits = vec![lit.as_str()];
                        let mut cur = child;
                        while cur.terminal_routes.is_empty()
                            && cur.wildcard_routes.is_empty()
                            && cur.compound_children.is_empty()
                            && cur.param_children.is_empty()
                            && cur.static_children.len() == 1
                        {
                            let (next_lit, next_child) = cur.static_children.iter().next().unwrap();
                            if !next_child.terminal_routes.is_empty()
                                || !next_child.wildcard_routes.is_empty()
                                || !next_child.has_children()
                            {
                                break;
                            }
                            lits.push(next_lit.as_str());
                            cur = next_child;
                        }
                        let p = format!("{}/", lits.join("/"));
                        let chain_next_pos = (base + p.encode_utf16().count()).to_string();
                        case_buf.push_str(&format!(
                            "{body_ind}if (pathname.startsWith({p:?}, {base})) {{\n"
                        ));
                        emit_node(
                            &mut case_buf,
                            cur,
                            depth + lits.len(),
                            &chain_next_pos,
                            true,
                            false,
                            &inner_ind,
                            params,
                            deferred_slices,
                            emit_leaf,
                        );
                        case_buf.push_str(&format!("{body_ind}}}\n"));
                    }
                    out.push_str(&case_buf);
                    out.push_str(&format!("{body_ind}break;\n"));
                    out.push_str(&format!("{case_ind}}}\n"));
                }
                out.push_str(&format!("{indent}}}\n"));
                return;
            }
        }
    }

    // Optimization 33: Hoist `const __pN = __eK + len` once when `pos_expr` is an offset expression
    let hoisted_pos_var;
    let pos_expr = if pos_expr.contains('+') && (has_terminal || has_children) {
        hoisted_pos_var = format!("__p{depth}");
        let rhs = pos_expr
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(pos_expr);
        out.push_str(&format!("{indent}const {hoisted_pos_var} = {rhs};\n"));
        hoisted_pos_var.as_str()
    } else {
        pos_expr
    };

    // Round 43: When `pos_expr` is `__nK` and `!pos_known_valid`, the parent param deferred a
    // ternary slice `__eK === -1 ? pathname.slice(P) : pathname.slice(P, __eK)`.
    // Inside `if (__nK === -1)` we know `__eK === -1` (-> `pathname.slice(P)`), and in all
    // non-wildcard child branches (`__nK !== -1`) we know `__eK !== -1` (-> `pathname.slice(P, __eK)`).
    let parent_ternary_parts: Option<(usize, String, String)> = if !pos_known_valid {
        pos_expr.strip_prefix("__n").and_then(|k| {
            let pat = format!("__e{k} === -1 ? ");
            deferred_slices.iter().enumerate().rev().find_map(|(idx, (_, expr))| {
                let rest = expr.strip_prefix(&pat)?;
                let (true_br, false_br) = rest.split_once(" : ")?;
                Some((idx, true_br.to_string(), false_br.to_string()))
            })
        })
    } else {
        None
    };

    // If this node has terminal routes (exact end of path reached)
    if has_terminal {
        let route = &node.terminal_routes[0];
        let end_cond = if depth == 0 {
            "__plen === 1".to_string()
        } else if pos_known_valid {
            format!("{pos_expr} === __plen")
        } else {
            format!("{pos_expr} === -1")
        };
        out.push_str(&format!("{indent}if ({end_cond}) {{\n"));
        let saved_term = parent_ternary_parts.as_ref().map(|(idx, true_br, _)| {
            let orig = std::mem::replace(&mut deferred_slices[*idx].1, true_br.clone());
            (*idx, orig)
        });
        emit_leaf_with_deferred(
            out,
            &format!("{indent}  "),
            route,
            params,
            deferred_slices,
            emit_leaf,
        );
        if let Some((idx, orig)) = saved_term {
            deferred_slices[idx].1 = orig;
        }
        out.push_str(&format!("{indent}}}\n"));
    }

    let saved_child_deferred = parent_ternary_parts.as_ref().map(|(idx, _, false_br)| {
        let orig = std::mem::replace(&mut deferred_slices[*idx].1, false_br.clone());
        (*idx, orig)
    });

    // Optimization 1 & Round 40: Leaf-only param / compound fast path.
    // When all dynamic children are terminal-only (no deeper segments or wildcards),
    // gate once with `pos < __plen && indexOf("/", pos) === -1`, slice `__sN` once,
    // and skip `__eN`, `__nN`, ternary slicing, and per-branch `if (__nN === -1)` checks.
    if node.static_children.is_empty()
        && node.wildcard_routes.is_empty()
        && (!node.compound_children.is_empty() || !node.param_children.is_empty())
        && node
            .compound_children
            .iter()
            .all(|b| b.child.is_terminal_only())
        && node
            .param_children
            .iter()
            .all(|b| b.child.is_terminal_only())
    {
        let seg_var = format!("__s{depth}");
        let guard = if depth == 0 {
            "__plen > 1".to_string()
        } else if pos_known_valid {
            format!("{pos_expr} < __plen")
        } else {
            // Optimization 31: Unsigned >>> 0 checks both !== -1 and < __plen in a single comparison
            format!("({pos_expr} >>> 0) < __plen")
        };
        out.push_str(&format!(
            "{indent}if ({guard} && pathname.indexOf(\"/\", {pos_expr}) === -1) {{\n"
        ));
        let inner = format!("{indent}  ");

        if node.compound_children.is_empty()
            && node.param_children.len() == 1
            && matches!(node.param_children[0].constraint, ParamConstraint::None)
        {
            // Optimization 16 & 42: Dead slice elimination & deferred parent slices at leaf
            let branch = &node.param_children[0];
            params.push(TrieParam {
                name: branch.param_name.clone(),
                expr: seg_var.clone(),
                safe_raw: false,
            });
            let mut leaf_buf = String::new();
            emit_leaf_with_deferred(
                &mut leaf_buf,
                &inner,
                &branch.child.terminal_routes[0],
                params,
                deferred_slices,
                emit_leaf,
            );
            if leaf_buf.contains(&seg_var) {
                out.push_str(&format!(
                    "{inner}const {seg_var} = pathname.slice({pos_expr});\n"
                ));
            }
            out.push_str(&leaf_buf);
            params.pop();
        } else {
            out.push_str(&format!(
                "{inner}const {seg_var} = pathname.slice({pos_expr});\n"
            ));
            for (c_idx, branch) in node.compound_children.iter().enumerate() {
                let match_var = format!("__cm_{depth}_{c_idx}");
                out.push_str(&format!(
                    "{inner}const {match_var} = __re_{}.exec({seg_var});\n",
                    branch.regex_idx
                ));
                out.push_str(&format!("{inner}if ({match_var} !== null) {{\n"));
                let pushed = branch.param_names.len();
                for (p_i, pname) in branch.param_names.iter().enumerate() {
                    params.push(TrieParam {
                        name: pname.clone(),
                        expr: format!("{match_var}[{}]", p_i + 1),
                        safe_raw: branch.param_safe_raw.get(p_i).copied().unwrap_or(false),
                    });
                }
                emit_leaf_with_deferred(
                    out,
                    &format!("{inner}  "),
                    &branch.child.terminal_routes[0],
                    params,
                    deferred_slices,
                    emit_leaf,
                );
                for _ in 0..pushed {
                    params.pop();
                }
                out.push_str(&format!("{inner}}}\n"));
            }
            for branch in &node.param_children {
                params.push(TrieParam {
                    name: branch.param_name.clone(),
                    expr: seg_var.clone(),
                    safe_raw: branch.constraint.is_safe_raw(),
                });
                match &branch.constraint {
                    ParamConstraint::None => {
                        emit_leaf_with_deferred(
                            out,
                            &inner,
                            &branch.child.terminal_routes[0],
                            params,
                            deferred_slices,
                            emit_leaf,
                        );
                        params.pop();
                        break;
                    }
                    ParamConstraint::InlineClass(cls) => {
                        out.push_str(&format!(
                            "{inner}if ({}({seg_var})) {{\n",
                            cls.helper_name()
                        ));
                        emit_leaf_with_deferred(
                            out,
                            &format!("{inner}  "),
                            &branch.child.terminal_routes[0],
                            params,
                            deferred_slices,
                            emit_leaf,
                        );
                        out.push_str(&format!("{inner}}}\n"));
                    }
                    ParamConstraint::Regex { idx, .. } => {
                        out.push_str(&format!("{inner}if (__re_{idx}.test({seg_var})) {{\n"));
                        emit_leaf_with_deferred(
                            out,
                            &format!("{inner}  "),
                            &branch.child.terminal_routes[0],
                            params,
                            deferred_slices,
                            emit_leaf,
                        );
                        out.push_str(&format!("{inner}}}\n"));
                    }
                }
                params.pop();
            }
        }
        out.push_str(&format!("{indent}}}\n"));
        if let Some((idx, orig)) = saved_child_deferred {
            deferred_slices[idx].1 = orig;
        }
        return;
    }

    if has_children {
        let seg_var = format!("__s{depth}");
        let end_var = format!("__e{depth}");
        let next_pos_var = format!("__n{depth}");

        let single_non_terminal_param = node.static_children.is_empty()
            && node.compound_children.is_empty()
            && node.param_children.len() == 1
            && node.wildcard_routes.is_empty()
            && node.param_children[0].child.terminal_routes.is_empty()
            && node.param_children[0].child.wildcard_routes.is_empty();
        let all_children_require_slash = node
            .static_children
            .values()
            .all(|c| c.terminal_routes.is_empty() && c.wildcard_routes.is_empty())
            && node
                .compound_children
                .iter()
                .all(|b| b.child.terminal_routes.is_empty() && b.child.wildcard_routes.is_empty())
            && node
                .param_children
                .iter()
                .all(|b| b.child.terminal_routes.is_empty() && b.child.wildcard_routes.is_empty());

        // Round 35: When `pos_expr >= 0` is guaranteed (`depth == 0 || pos_known_valid`):
        // - For `single_non_terminal_param` with `ParamConstraint::None`, `pathname.indexOf("/", pos) > pos`
        //   already implies `pos < __plen` and `!== -1` in a single branch.
        // - When `all_children_require_slash`, `const __eN = pathname.indexOf("/", pos); if (__eN !== -1)`
        //   implies `pos < __plen`, skips `slice`+`switch` on single-segment 404s, and drops the ternary.
        let pos_non_negative = depth == 0 || pos_known_valid;
        let skip_outer_len_for_single_param = pos_non_negative
            && single_non_terminal_param
            && matches!(node.param_children[0].constraint, ParamConstraint::None);
        let slash_gated_no_outer =
            pos_non_negative && !skip_outer_len_for_single_param && all_children_require_slash;

        let (inner, close_outer_brace) = if skip_outer_len_for_single_param {
            out.push_str(&format!(
                "{indent}const {end_var} = pathname.indexOf(\"/\", {pos_expr});\n"
            ));
            (indent.to_string(), false)
        } else if slash_gated_no_outer {
            out.push_str(&format!(
                "{indent}const {end_var} = pathname.indexOf(\"/\", {pos_expr});\n"
            ));
            out.push_str(&format!("{indent}if ({end_var} !== -1) {{\n"));
            (format!("{indent}  "), true)
        } else {
            let guard = if depth == 0 {
                "__plen > 1".to_string()
            } else if pos_known_valid {
                format!("{pos_expr} < __plen")
            } else {
                // Optimization 31: Unsigned >>> 0 checks both !== -1 and < __plen in a single comparison
                format!("({pos_expr} >>> 0) < __plen")
            };
            out.push_str(&format!("{indent}if ({guard}) {{\n"));
            let inner = format!("{indent}  ");
            out.push_str(&format!(
                "{inner}const {end_var} = pathname.indexOf(\"/\", {pos_expr});\n"
            ));
            (inner, true)
        };

        let need_seg_early = !node.static_children.is_empty()
            || !node.compound_children.is_empty()
            || node
                .param_children
                .iter()
                .any(|b| !matches!(b.constraint, ParamConstraint::None));
        if need_seg_early {
            if slash_gated_no_outer {
                out.push_str(&format!(
                    "{inner}const {seg_var} = pathname.slice({pos_expr}, {end_var});\n"
                ));
            } else {
                out.push_str(&format!(
                    "{inner}const {seg_var} = {end_var} === -1 ? pathname.slice({pos_expr}) : pathname.slice({pos_expr}, {end_var});\n"
                ));
            }
        }
        // Round 34 & 35: When `pos_expr` is a compile-time integer constant, static children
        // without wildcard-plus-children can fold their next position to `base + lit_utf16 + 1`
        // (using `if (__eN === -1)` directly for terminal routes). If no branch needs `__nN`,
        // omit `const __nN = ...` completely.
        let base_const_pos = pos_expr.parse::<usize>().ok();
        let can_const_fold_static = |c: &TrieNode| -> bool {
            base_const_pos.is_some()
                && (c.wildcard_routes.is_empty()
                    || (c.terminal_routes.is_empty() && !c.has_children()))
        };
        let all_static_const_folded = node.static_children.values().all(can_const_fold_static);
        let needs_next_pos = !single_non_terminal_param
            && (!all_static_const_folded
                || !node.compound_children.is_empty()
                || !node.param_children.is_empty());
        if needs_next_pos {
            if slash_gated_no_outer {
                out.push_str(&format!("{inner}const {next_pos_var} = {end_var} + 1;\n"));
            } else {
                out.push_str(&format!(
                    "{inner}const {next_pos_var} = {end_var} === -1 ? -1 : {end_var} + 1;\n"
                ));
            }
        }

        // 1. O(1) switch table for static child segments
        if !node.static_children.is_empty() {
            out.push_str(&format!("{inner}switch ({seg_var}) {{\n"));
            let case_indent = format!("{inner}  ");
            let body_indent = format!("{inner}    ");
            for (lit, child) in &node.static_children {
                out.push_str(&format!("{case_indent}case {lit:?}: {{\n"));
                let mut case_buf = String::new();
                if let (Some(base), true) = (
                    base_const_pos,
                    !child.terminal_routes.is_empty() && child.wildcard_routes.is_empty(),
                ) {
                    let const_next_pos = (base + lit.encode_utf16().count() + 1).to_string();
                    case_buf.push_str(&format!("{body_indent}if ({end_var} === -1) {{\n"));
                    let mut term_buf = String::new();
                    let term_indent = format!("{body_indent}  ");
                    emit_leaf_with_deferred(
                        &mut term_buf,
                        &term_indent,
                        &child.terminal_routes[0],
                        params,
                        deferred_slices,
                        emit_leaf,
                    );
                    case_buf.push_str(&term_buf);
                    if child.has_children() {
                        let term_last = term_buf.trim_end().rsplit('\n').next().unwrap_or("");
                        if term_last.starts_with(&format!("{term_indent}return ")) {
                            case_buf.push_str(&format!("{body_indent}}}\n"));
                            emit_node(
                                &mut case_buf,
                                child,
                                depth + 1,
                                &const_next_pos,
                                true,
                                true,
                                &body_indent,
                                params,
                                deferred_slices,
                                emit_leaf,
                            );
                        } else {
                            case_buf.push_str(&format!("{body_indent}}} else {{\n"));
                            emit_node(
                                &mut case_buf,
                                child,
                                depth + 1,
                                &const_next_pos,
                                true,
                                true,
                                &term_indent,
                                params,
                                deferred_slices,
                                emit_leaf,
                            );
                            case_buf.push_str(&format!("{body_indent}}}\n"));
                        }
                    } else {
                        case_buf.push_str(&format!("{body_indent}}}\n"));
                    }
                } else {
                    let (child_pos_str, child_pos_known_valid) = if let (Some(base), true) = (
                        base_const_pos,
                        child.terminal_routes.is_empty() && child.wildcard_routes.is_empty(),
                    ) {
                        ((base + lit.encode_utf16().count() + 1).to_string(), true)
                    } else {
                        (next_pos_var.clone(), slash_gated_no_outer)
                    };
                    emit_node(
                        &mut case_buf,
                        child,
                        depth + 1,
                        &child_pos_str,
                        child_pos_known_valid,
                        false,
                        &body_indent,
                        params,
                        deferred_slices,
                        emit_leaf,
                    );
                }
                out.push_str(&case_buf);
                // Optimization 32: Omit unreachable `break;` when case ends with an unconditional `return`
                let last_line = case_buf.trim_end().rsplit('\n').next().unwrap_or("");
                let ends_with_top_return = last_line.starts_with(&format!("{body_indent}return "));
                if !ends_with_top_return {
                    out.push_str(&format!("{body_indent}break;\n"));
                }
                out.push_str(&format!("{case_indent}}}\n"));
            }
            out.push_str(&format!("{inner}}}\n"));
        }

        // 1.5. Compound segment branches (e.g. `:name.:ext`, `item-:id`)
        for (c_idx, branch) in node.compound_children.iter().enumerate() {
            let match_var = format!("__cm_{depth}_{c_idx}");
            out.push_str(&format!(
                "{inner}const {match_var} = __re_{}.exec({seg_var});\n",
                branch.regex_idx
            ));
            out.push_str(&format!("{inner}if ({match_var} !== null) {{\n"));
            let pushed = branch.param_names.len();
            for (p_i, pname) in branch.param_names.iter().enumerate() {
                params.push(TrieParam {
                    name: pname.clone(),
                    expr: format!("{match_var}[{}]", p_i + 1),
                    safe_raw: branch.param_safe_raw.get(p_i).copied().unwrap_or(false),
                });
            }
            emit_node(
                out,
                &branch.child,
                depth + 1,
                &next_pos_var,
                slash_gated_no_outer,
                false,
                &format!("{inner}  "),
                params,
                deferred_slices,
                emit_leaf,
            );
            for _ in 0..pushed {
                params.pop();
            }
            out.push_str(&format!("{inner}}}\n"));
        }

        // 2. Parameterized child branches
        for branch in &node.param_children {
            // Optimization 41: When child requires a trailing "/", `__eN !== -1` is guaranteed by `__eN > pos`
            let must_have_slash = branch.child.terminal_routes.is_empty()
                && branch.child.wildcard_routes.is_empty();
            let cond = match &branch.constraint {
                ParamConstraint::None => {
                    if must_have_slash {
                        format!("{end_var} > {pos_expr}")
                    } else {
                        format!("{end_var} === -1 || {end_var} > {pos_expr}")
                    }
                }
                ParamConstraint::InlineClass(cls) => {
                    if must_have_slash && !slash_gated_no_outer {
                        format!("{end_var} !== -1 && {}({seg_var})", cls.helper_name())
                    } else {
                        format!("{}({seg_var})", cls.helper_name())
                    }
                }
                ParamConstraint::Regex { idx, .. } => {
                    if must_have_slash {
                        format!("{end_var} > {pos_expr} && __re_{idx}.test({seg_var})")
                    } else {
                        format!(
                            "({end_var} === -1 || {end_var} > {pos_expr}) && __re_{idx}.test({seg_var})"
                        )
                    }
                }
            };
            out.push_str(&format!("{inner}if ({cond}) {{\n"));
            let child_indent = format!("{inner}  ");
            // Round 35: Pass `(__eN + 1)` directly for `single_non_terminal_param` so child
            // Radix/startsWith can fold `(__eN + 1) + k -> (__eN + (k + 1))` and emit
            // `pathname.startsWith("/prefix/", __eN)` without an intermediate `const __nN`.
            let child_pos = if single_non_terminal_param {
                format!("({end_var} + 1)")
            } else {
                next_pos_var.clone()
            };
            // Optimization 42: Defer param slicing to leaf when !need_seg_early
            let slice_expr = if must_have_slash || slash_gated_no_outer {
                format!("pathname.slice({pos_expr}, {end_var})")
            } else {
                format!("{end_var} === -1 ? pathname.slice({pos_expr}) : pathname.slice({pos_expr}, {end_var})")
            };
            let pushed_deferred = !need_seg_early;
            if pushed_deferred {
                deferred_slices.push((seg_var.clone(), slice_expr));
            }
            params.push(TrieParam {
                name: branch.param_name.clone(),
                expr: seg_var.clone(),
                safe_raw: branch.constraint.is_safe_raw(),
            });
            emit_node(
                out,
                &branch.child,
                depth + 1,
                &child_pos,
                single_non_terminal_param || slash_gated_no_outer,
                false,
                &child_indent,
                params,
                deferred_slices,
                emit_leaf,
            );
            params.pop();
            if pushed_deferred {
                deferred_slices.pop();
            }
            out.push_str(&format!("{inner}}}\n"));
        }

        if close_outer_brace {
            out.push_str(&format!("{indent}}}\n"));
        }
    }

    if let Some((idx, orig)) = saved_child_deferred {
        deferred_slices[idx].1 = orig;
    }

    // 3. Wildcard routes at this node match any remaining path (including empty suffix)
    if !node.wildcard_routes.is_empty() {
        let route = &node.wildcard_routes[0];
        emit_leaf_with_deferred(out, indent, route, params, deferred_slices, emit_leaf);
    }
}

fn add_offset_expr(pos_expr: &str, delta: usize) -> String {
    if let Ok(n) = pos_expr.parse::<usize>() {
        (n + delta).to_string()
    } else if let Some(inner) = pos_expr.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        if let Some((base, num_str)) = inner.rsplit_once(" + ") {
            if let Ok(k) = num_str.parse::<usize>() {
                return format!("({base} + {})", k + delta);
            }
        }
        format!("({pos_expr} + {delta})")
    } else {
        format!("({pos_expr} + {delta})")
    }
}

pub fn emit_params(out: &mut String, indent: &str, params: &[TrieParam]) {
    if params.is_empty() {
        return;
    }
    let fields: Vec<String> = params
        .iter()
        .map(|p| format!("{:?}: {}", p.name, p.expr))
        .collect();
    out.push_str(&format!("{indent}c._p = {{ {} }};\n", fields.join(", ")));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::parse_path;

    #[test]
    fn builds_nested_switch_trie_for_shared_prefixes() {
        let mut root = TrieNode::default();
        let regex_map = HashMap::new();

        let p1 = parse_path("/api/v1/users/:id").unwrap();
        let p2 = parse_path("/api/v1/posts/:id").unwrap();
        let p3 = parse_path("/api/v1/orgs/:org/repos/:repo").unwrap();

        root.insert(
            &p1.segments,
            TrieRoute {
                order: 0,
                chain: vec!["__h_0".into()],
                head_aware: false,
                route_path: None,
            },
            &regex_map,
        );
        root.insert(
            &p2.segments,
            TrieRoute {
                order: 1,
                chain: vec!["__h_1".into()],
                head_aware: false,
                route_path: None,
            },
            &regex_map,
        );
        root.insert(
            &p3.segments,
            TrieRoute {
                order: 2,
                chain: vec!["__h_2".into()],
                head_aware: false,
                route_path: None,
            },
            &regex_map,
        );

        let mut js = String::new();
        emit_trie(&mut js, &root, "", &mut |buf, ind, route, _| {
            buf.push_str(&format!("{ind}return {};\n", route.chain[0]));
        });

        assert!(js.contains("pathname.startsWith(\"api/v1/\", 1)"));
        assert!(js.contains("pathname.startsWith(\"orgs/\", 8)"));
        assert!(js.contains("pathname.startsWith(\"posts/\", 8)"));
        assert!(js.contains("pathname.startsWith(\"users/\", 8)"));
    }
}
