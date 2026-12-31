//! Inlined step flattening and custom post-middleware JS emission extracted from `dispatch_inlined.rs`.

use super::FusedHeaderPool;
use super::dispatch_return::build_inlined_return_stmt;
use super::inliner::{InlineResponse, InlinedStep};
use super::middleware_fusion::{CustomPostStep, StaticHeaderMw};

pub(super) fn emit_inlined_steps(
    steps: &[InlinedStep],
    mws: &[StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    inlined_on_error: Option<&InlineResponse>,
) -> Option<Vec<String>> {
    let mut step_stmts = Vec::with_capacity(steps.len());
    for step in steps {
        match step {
            InlinedStep::Stmt(s) => step_stmts.push(s.clone()),
            InlinedStep::EarlyReturn(er) => {
                let er_ret = build_inlined_return_stmt(
                    &er.res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                let mut er_parts = er.stmts.clone();
                er_parts.extend(er.res.preamble.iter().cloned());
                if er.cond.is_empty() {
                    if er_parts.is_empty() {
                        step_stmts.push(er_ret);
                    } else {
                        step_stmts.push(format!("{{ {} {er_ret} }}", er_parts.join(" ")));
                    }
                } else if er_parts.is_empty() {
                    step_stmts.push(format!("if ({}) {er_ret}", er.cond));
                } else {
                    step_stmts.push(format!(
                        "if ({}) {{ {} {er_ret} }}",
                        er.cond,
                        er_parts.join(" ")
                    ));
                }
            }
            InlinedStep::TryReturn {
                stmts,
                res,
                catch_var,
            } => {
                let try_ret = build_inlined_return_stmt(
                    res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                let mut try_parts = stmts.clone();
                try_parts.extend(res.preamble.iter().cloned());
                let body = if try_parts.is_empty() {
                    try_ret
                } else {
                    format!("{} {try_ret}", try_parts.join(" "))
                };
                if let Some(cv) = catch_var {
                    step_stmts.push(format!(
                        "let {cv}; try {{ {body} }} catch (__pyris_e) {{ {cv} = __pyris_e; }}"
                    ));
                } else {
                    step_stmts.push(format!("try {{ {body} }} catch {{}}"));
                }
            }
            InlinedStep::TryCatchReturn {
                stmts,
                catch_var,
                catch_stmts,
                res,
            } => {
                let catch_ret = build_inlined_return_stmt(
                    res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                let try_body = stmts.join(" ");
                let mut catch_parts = catch_stmts.clone();
                catch_parts.extend(res.preamble.iter().cloned());
                let catch_body = if catch_parts.is_empty() {
                    catch_ret
                } else {
                    format!("{} {catch_ret}", catch_parts.join(" "))
                };
                if let Some(cv) = catch_var {
                    step_stmts.push(format!(
                        "try {{ {try_body} }} catch ({cv}) {{ {catch_body} }}"
                    ));
                } else {
                    step_stmts.push(format!("try {{ {try_body} }} catch {{ {catch_body} }}"));
                }
            }
            InlinedStep::Loop {
                header,
                do_cond,
                body,
            } => {
                let body_stmts =
                    emit_inlined_steps(body, mws, head_aware, header_pool, inlined_on_error)?;
                if let Some(dc) = do_cond {
                    step_stmts.push(format!("do {{ {} }} while ({dc});", body_stmts.join(" ")));
                } else {
                    step_stmts.push(format!("{header} {{ {} }}", body_stmts.join(" ")));
                }
            }
            InlinedStep::Switch {
                discriminant,
                cases,
            } => {
                let mut case_strs = Vec::with_capacity(cases.len());
                for (test, scoped, body) in cases {
                    let lbl = match test {
                        Some(t) => format!("case {t}:"),
                        None => "default:".to_string(),
                    };
                    if body.is_empty() {
                        case_strs.push(lbl);
                    } else {
                        let body_stmts = emit_inlined_steps(
                            body,
                            mws,
                            head_aware,
                            header_pool,
                            inlined_on_error,
                        )?;
                        let joined = body_stmts.join(" ");
                        if *scoped {
                            case_strs.push(format!("{lbl} {{ {joined} }}"));
                        } else {
                            case_strs.push(format!("{lbl} {joined}"));
                        }
                    }
                }
                step_stmts.push(format!(
                    "switch ({discriminant}) {{ {} }}",
                    case_strs.join(" ")
                ));
            }
            InlinedStep::IfBranch {
                test,
                consequent,
                alternate,
            } => {
                let cons_stmts = emit_inlined_steps(
                    consequent,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                if let Some(alt) = alternate {
                    let alt_stmts =
                        emit_inlined_steps(alt, mws, head_aware, header_pool, inlined_on_error)?;
                    step_stmts.push(format!(
                        "if ({test}) {{ {} }} else {{ {} }}",
                        cons_stmts.join(" "),
                        alt_stmts.join(" ")
                    ));
                } else {
                    step_stmts.push(format!("if ({test}) {{ {} }}", cons_stmts.join(" ")));
                }
            }
            InlinedStep::TryBlock {
                try_body,
                catch,
                finally_body,
            } => {
                let try_stmts = emit_inlined_steps(
                    try_body,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                let mut code = format!("try {{ {} }}", try_stmts.join(" "));
                if let Some((cv, cb)) = catch {
                    let catch_stmts = emit_inlined_steps(
                        cb,
                        mws,
                        head_aware,
                        header_pool,
                        inlined_on_error,
                    )?;
                    if let Some(v) = cv {
                        code.push_str(&format!(" catch ({v}) {{ {} }}", catch_stmts.join(" ")));
                    } else {
                        code.push_str(&format!(" catch {{ {} }}", catch_stmts.join(" ")));
                    }
                }
                if let Some(fb) = finally_body {
                    let fin_stmts = emit_inlined_steps(
                        fb,
                        mws,
                        head_aware,
                        header_pool,
                        inlined_on_error,
                    )?;
                    code.push_str(&format!(" finally {{ {} }}", fin_stmts.join(" ")));
                }
                step_stmts.push(code);
            }
            InlinedStep::Block(body) => {
                let blk_stmts = emit_inlined_steps(
                    body,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                step_stmts.push(format!("{{ {} }}", blk_stmts.join(" ")));
            }
            InlinedStep::Labeled { label, body } => {
                let lbl_stmts = emit_inlined_steps(
                    std::slice::from_ref(body.as_ref()),
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                step_stmts.push(format!("{label}: {}", lbl_stmts.join(" ")));
            }
        }
    }
    Some(step_stmts)
}

pub(super) fn custom_post_uses_set_res(steps: &[CustomPostStep]) -> bool {
    steps.iter().any(|step| match step {
        CustomPostStep::Stmt(s) => s.contains("__pyris_set_res("),
        CustomPostStep::If {
            then_steps,
            else_steps,
            ..
        } => custom_post_uses_set_res(then_steps) || custom_post_uses_set_res(else_steps),
        CustomPostStep::Try {
            try_steps,
            catch_clause,
            finally_steps,
        } => {
            custom_post_uses_set_res(try_steps)
                || catch_clause
                    .as_ref()
                    .is_some_and(|(_, cs)| custom_post_uses_set_res(cs))
                || custom_post_uses_set_res(finally_steps)
        }
        CustomPostStep::Switch { cases, .. } => cases
            .iter()
            .any(|(_, cs, _)| custom_post_uses_set_res(cs)),
        CustomPostStep::Loop { body_steps, .. } => custom_post_uses_set_res(body_steps),
        CustomPostStep::LocalConst { .. } | CustomPostStep::SetHeader { .. } => false,
    })
}

pub(super) fn emit_custom_post_steps_js(
    steps: &[CustomPostStep],
    mw_prefix: &str,
    res_var: &str,
) -> String {
    let mut parts = Vec::with_capacity(steps.len());
    for step in steps {
        match step {
            CustomPostStep::LocalConst { ident, expr } => {
                let lid = ident.replace("__PYRIS_MW_", mw_prefix);
                let lexpr = expr
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                parts.push(format!("const {lid} = {lexpr};"));
            }
            CustomPostStep::SetHeader {
                key_expr,
                val_expr,
                append,
            } => {
                let k = key_expr
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let v = val_expr
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let app_js = if *append { "true" } else { "false" };
                parts.push(format!("{res_var} = __pyris_res_hdr({res_var}, {k}, {v}, {app_js});"));
            }
            CustomPostStep::Stmt(st) => {
                let s = st
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                parts.push(s);
            }
            CustomPostStep::If {
                cond,
                then_steps,
                else_steps,
            } => {
                let c = cond
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let tb = emit_custom_post_steps_js(then_steps, mw_prefix, res_var);
                if else_steps.is_empty() {
                    parts.push(format!("if ({c}) {{ {tb} }}"));
                } else {
                    let eb = emit_custom_post_steps_js(else_steps, mw_prefix, res_var);
                    parts.push(format!("if ({c}) {{ {tb} }} else {{ {eb} }}"));
                }
            }
            CustomPostStep::Try {
                try_steps,
                catch_clause,
                finally_steps,
            } => {
                let tb = emit_custom_post_steps_js(try_steps, mw_prefix, res_var);
                if try_steps.is_empty() && catch_clause.is_none() {
                    let fb = emit_custom_post_steps_js(finally_steps, mw_prefix, res_var);
                    if !fb.is_empty() {
                        parts.push(fb);
                    }
                } else if catch_clause.is_none() && finally_steps.is_empty() {
                    if !tb.is_empty() {
                        parts.push(tb);
                    }
                } else {
                    let mut s = format!("try {{ {tb} }}");
                    if let Some((param, csteps)) = catch_clause {
                        let cb = emit_custom_post_steps_js(csteps, mw_prefix, res_var);
                        if let Some(p) = param {
                            let pid = p.replace("__PYRIS_MW_", mw_prefix);
                            s.push_str(&format!(" catch ({pid}) {{ {cb} }}"));
                        } else {
                            s.push_str(&format!(" catch {{ {cb} }}"));
                        }
                    }
                    if !finally_steps.is_empty() {
                        let fb = emit_custom_post_steps_js(finally_steps, mw_prefix, res_var);
                        s.push_str(&format!(" finally {{ {fb} }}"));
                    }
                    parts.push(s);
                }
            }
            CustomPostStep::Switch {
                discriminant,
                cases,
            } => {
                let disc = discriminant
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let mut case_parts = Vec::with_capacity(cases.len());
                for (test_opt, csteps, ends_with_break) in cases {
                    let lbl = match test_opt {
                        Some(t) => {
                            let tj = t
                                .replace("__PYRIS_MW_", mw_prefix)
                                .replace("__PYRIS_POST_RES__", res_var);
                            format!("case {tj}:")
                        }
                        None => "default:".to_string(),
                    };
                    let body = emit_custom_post_steps_js(csteps, mw_prefix, res_var);
                    let mut arm = lbl;
                    if !body.is_empty() {
                        arm.push(' ');
                        arm.push_str(&body);
                    }
                    if *ends_with_break {
                        arm.push_str(" break;");
                    }
                    case_parts.push(arm);
                }
                parts.push(format!("switch ({disc}) {{ {} }}", case_parts.join(" ")));
            }
            CustomPostStep::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
            } => {
                let hdr = header_prefix
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let body = emit_custom_post_steps_js(body_steps, mw_prefix, res_var);
                if footer_suffix.is_empty() {
                    parts.push(format!("{hdr} {{ {body} }}"));
                } else {
                    let ftr = footer_suffix
                        .replace("__PYRIS_MW_", mw_prefix)
                        .replace("__PYRIS_POST_RES__", res_var);
                    parts.push(format!("{hdr} {{ {body} }} {ftr}"));
                }
            }
        }
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::custom_post_uses_set_res;
    use crate::codegen::middleware_types::CustomPostStep;

    #[test]
    fn custom_post_uses_set_res_detects_try_catch_and_finally_independently() {
        let noop = CustomPostStep::Stmt("console.log(1);".to_string());
        let set_res = CustomPostStep::Stmt(
            "__PYRIS_POST_RES__ = __pyris_set_res(__PYRIS_POST_RES__, new Response(\"x\"));"
                .to_string(),
        );

        let catch_only = CustomPostStep::Try {
            try_steps: vec![noop.clone()],
            catch_clause: Some((Some("e".to_string()), vec![set_res.clone()])),
            finally_steps: vec![],
        };
        assert!(
            custom_post_uses_set_res(&[catch_only]),
            "catch-only __pyris_set_res must be detected even when try/finally do not use it"
        );

        let finally_only = CustomPostStep::Try {
            try_steps: vec![noop.clone()],
            catch_clause: Some((Some("e".to_string()), vec![noop.clone()])),
            finally_steps: vec![set_res],
        };
        assert!(
            custom_post_uses_set_res(&[finally_only]),
            "finally-only __pyris_set_res must be detected even when try/catch do not use it"
        );

        let none = CustomPostStep::Try {
            try_steps: vec![noop.clone()],
            catch_clause: Some((Some("e".to_string()), vec![noop.clone()])),
            finally_steps: vec![noop],
        };
        assert!(
            !custom_post_uses_set_res(&[none]),
            "Try without __pyris_set_res in any branch must return false"
        );
    }
}


