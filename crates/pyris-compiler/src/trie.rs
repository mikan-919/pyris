//! Compile-time Segment Trie builder and zero-allocation JS dispatcher emitter.
//!
//! Compiles arbitrarily many dynamic routes (100+ routes) into O(depth) nested
//! `switch` + `indexOf("/", pos)` decision trees with zero array allocations.

use std::collections::{BTreeMap, HashMap};

use crate::path::PathSegment;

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
    pub regex_idx: Option<usize>,
    pub child: TrieNode,
}

#[derive(Debug, Clone)]
pub struct CompoundBranch {
    pub param_names: Vec<String>,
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
                let regex_idx = regex.as_ref().map(|r| regex_map[r]);
                if let Some(existing) = self
                    .param_children
                    .iter_mut()
                    .find(|b| b.param_name == *name && b.regex_idx == regex_idx)
                {
                    existing.child.insert(&segments[1..], route.clone(), regex_map);
                } else {
                    let mut child = TrieNode::default();
                    child.insert(&segments[1..], route.clone(), regex_map);
                    self.param_children.push(ParamBranch {
                        param_name: name.clone(),
                        regex_idx,
                        child,
                    });
                }
                // Branch B: optional segment omitted
                if *optional {
                    self.insert(&segments[1..], route, regex_map);
                }
            }
            PathSegment::Compound { regex, param_names } => {
                let regex_idx = regex_map[regex];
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
}

/// Emit zero-allocation `indexOf` + `switch` JS code for a compiled Segment Trie.
pub fn emit_trie(
    out: &mut String,
    node: &TrieNode,
    indent: &str,
    emit_return: &dyn Fn(&mut String, &str, &[String], bool),
) {
    if node.is_empty() {
        return;
    }
    let mut params: Vec<(String, String)> = Vec::new();
    emit_node(out, node, 0, "1", indent, &mut params, emit_return);
}

fn emit_node(
    out: &mut String,
    node: &TrieNode,
    depth: usize,
    pos_expr: &str,
    indent: &str,
    params: &mut Vec<(String, String)>,
    emit_return: &dyn Fn(&mut String, &str, &[String], bool),
) {
    let has_children = !node.static_children.is_empty()
        || !node.compound_children.is_empty()
        || !node.param_children.is_empty();

    // If this node has terminal routes (exact end of path reached)
    if !node.terminal_routes.is_empty() {
        let route = &node.terminal_routes[0];
        let end_cond = if depth == 0 {
            "__plen === 1".to_string()
        } else {
            format!("{pos_expr} === -1")
        };
        out.push_str(&format!("{indent}if ({end_cond}) {{\n"));
        out.push_str(&format!(
            "{indent}  const c = new __PyrisContext(request, pathname, env, executionCtx);\n"
        ));
        if let Some(rp) = &route.route_path {
            out.push_str(&format!("{indent}  c._routePath = {rp:?};\n"));
        }
        emit_params(out, &format!("{indent}  "), params);
        emit_return(out, &format!("{indent}  "), &route.chain, route.head_aware);
        out.push_str(&format!("{indent}}}\n"));
    }

    if has_children {
        let seg_var = format!("__s{depth}");
        let end_var = format!("__e{depth}");
        let next_pos_var = format!("__n{depth}");

        let guard = if depth == 0 {
            "__plen > 1".to_string()
        } else {
            format!("{pos_expr} !== -1 && {pos_expr} < __plen")
        };

        out.push_str(&format!("{indent}if ({guard}) {{\n"));
        let inner = format!("{indent}  ");
        out.push_str(&format!(
            "{inner}const {end_var} = pathname.indexOf(\"/\", {pos_expr});\n"
        ));
        out.push_str(&format!(
            "{inner}const {seg_var} = {end_var} === -1 ? pathname.slice({pos_expr}) : pathname.slice({pos_expr}, {end_var});\n"
        ));
        out.push_str(&format!(
            "{inner}const {next_pos_var} = {end_var} === -1 ? -1 : {end_var} + 1;\n"
        ));

        // 1. O(1) switch table for static child segments
        if !node.static_children.is_empty() {
            out.push_str(&format!("{inner}switch ({seg_var}) {{\n"));
            let case_indent = format!("{inner}  ");
            let body_indent = format!("{inner}    ");
            for (lit, child) in &node.static_children {
                out.push_str(&format!("{case_indent}case {lit:?}: {{\n"));
                emit_node(
                    out,
                    child,
                    depth + 1,
                    &next_pos_var,
                    &body_indent,
                    params,
                    emit_return,
                );
                out.push_str(&format!("{body_indent}break;\n"));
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
                params.push((pname.clone(), format!("{match_var}[{}]", p_i + 1)));
            }
            emit_node(
                out,
                &branch.child,
                depth + 1,
                &next_pos_var,
                &format!("{inner}  "),
                params,
                emit_return,
            );
            for _ in 0..pushed {
                params.pop();
            }
            out.push_str(&format!("{inner}}}\n"));
        }

        // 2. Parameterized child branches (regex-constrained first or in registration order)
        for branch in &node.param_children {
            let cond = match branch.regex_idx {
                Some(re_idx) => format!("{seg_var}.length > 0 && __re_{re_idx}.test({seg_var})"),
                None => format!("{seg_var}.length > 0"),
            };
            out.push_str(&format!("{inner}if ({cond}) {{\n"));
            params.push((branch.param_name.clone(), seg_var.clone()));
            emit_node(
                out,
                &branch.child,
                depth + 1,
                &next_pos_var,
                &format!("{inner}  "),
                params,
                emit_return,
            );
            params.pop();
            out.push_str(&format!("{inner}}}\n"));
        }

        out.push_str(&format!("{indent}}}\n"));
    }

    // 3. Wildcard routes at this node match any remaining path (including empty suffix)
    if !node.wildcard_routes.is_empty() {
        let route = &node.wildcard_routes[0];
        out.push_str(&format!("{indent}{{\n"));
        out.push_str(&format!(
            "{indent}  const c = new __PyrisContext(request, pathname, env, executionCtx);\n"
        ));
        if let Some(rp) = &route.route_path {
            out.push_str(&format!("{indent}  c._routePath = {rp:?};\n"));
        }
        emit_params(out, &format!("{indent}  "), params);
        emit_return(out, &format!("{indent}  "), &route.chain, route.head_aware);
        out.push_str(&format!("{indent}}}\n"));
    }
}

fn emit_params(out: &mut String, indent: &str, params: &[(String, String)]) {
    if params.is_empty() {
        return;
    }
    let fields: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{k:?}: {v}"))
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
        emit_trie(&mut js, &root, "", &|buf, ind, chain, _| {
            buf.push_str(&format!("{ind}return {};\n", chain[0]));
        });

        assert!(js.contains("switch (__s0)"));
        assert!(js.contains("case \"api\":"));
        assert!(js.contains("case \"v1\":"));
        assert!(js.contains("case \"users\":"));
        assert!(js.contains("case \"posts\":"));
        assert!(js.contains("case \"orgs\":"));
    }
}
