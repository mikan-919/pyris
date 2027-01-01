//! Tree-shaken runtime emission (`__PyrisContext`, `__PyrisRequest`, HTML & compose helpers).

use crate::trie::InlineCharClass;

use super::analysis::RuntimeFeatures;

pub(super) fn emit_runtime(out: &mut String, f: &RuntimeFeatures) {
    if f.needs_dec_path {
        out.push_str(r#"function __pyris_dec_path(p) {
  const f = (v) => decodeURI(v.indexOf("%25") === -1 ? v : v.replace(/%25/g, "%2525"));
  try { return f(p); } catch { return p.replace(/(?:%[0-9A-Fa-f]{2})+/g, (m) => { try { return f(m); } catch { return m; } }); }
}
"#);
    }
    if f.needs_single {
        out.push_str("const __pyris_noop_next = () => {};\n");
    }
    if f.needs_json_const {
        out.push_str("const __JSON_200 = { status: 200, headers: new Headers({ \"content-type\": \"application/json; charset=UTF-8\" }) };\n");
    }
    if f.needs_html_const {
        out.push_str("const __HTML_200 = { status: 200, headers: new Headers({ \"content-type\": \"text/html; charset=UTF-8\" }) };\n");
    }

    if f.req_param {
        out.push_str(r#"
function __pyris_decode(v) {
  if (v === undefined || v.indexOf("%") === -1) return v;
  try { return decodeURIComponent(v); } catch { return v; }
}
"#);
    }
    if f.needs_jstr {
        out.push_str(r#"
const __PYRIS_JSTR_RE = /[\x00-\x1f"\\]/;
function __pyris_jstr(s) {
  return __PYRIS_JSTR_RE.test(s) ? JSON.stringify(s) : '"' + s + '"';
}
"#);
    }
    if f.needs_jstr_n {
        out.push_str(r#"
function __pyris_jstr_n(s) {
  return s == null ? "null" : __pyris_jstr(s);
}
"#);
    }
    if f.needs_jstr_dec {
        out.push_str(r#"
const __PYRIS_JDEC_RE = /[\x00-\x1f"%\\]/;
function __pyris_jstr_dec(s) {
  if (!__PYRIS_JDEC_RE.test(s)) return s;
  if (s.indexOf("%") !== -1) { try { s = decodeURIComponent(s); } catch {} }
  return JSON.stringify(s).slice(1, -1);
}
"#);
    }
    if f.needs_jnum {
        out.push_str(r#"
function __pyris_jnum(n) {
  return Number.isFinite(n) ? n : "null";
}
"#);
    }
    if f.needs_jkv {
        out.push_str(r#"
function __pyris_jkv(k, v, sep) {
  if (v === undefined) return "";
  const t = typeof v;
  if (t === "string") return sep + k + __pyris_jstr(v);
  if (t === "number") return sep + k + (Number.isFinite(v) ? v : "null");
  if (t === "boolean") return sep + k + v;
  if (v === null) return sep + k + "null";
  if (t === "function" || t === "symbol") return "";
  const s = JSON.stringify(v);
  return s === undefined ? "" : sep + k + s;
}
"#);
    }
    if f.needs_jkv_t {
        out.push_str(r#"
function __pyris_jkv_t(k, v) {
  const r = __pyris_jkv(k, v, "");
  return r ? r + "," : "";
}
"#);
    }
    if f.needs_jcat {
        out.push_str(r#"
function __pyris_jcat(a, b) { return a && b ? a + "," + b : a || b; }
"#);
    }
    if f.needs_hesc {
        out.push_str(r#"
const __PYRIS_HESC_RE = /[&<>"']/;
function __pyris_hesc_slow(s, i) {
  let r = s.slice(0, i), l = i;
  for (let n = s.length; i < n; i++) {
    let e;
    switch (s.charCodeAt(i)) {
      case 38: e = "&amp;"; break;
      case 60: e = "&lt;"; break;
      case 62: e = "&gt;"; break;
      case 34: e = "&quot;"; break;
      case 39: e = "&#39;"; break;
      default: continue;
    }
    r += s.slice(l, i) + e;
    l = i + 1;
  }
  return l < s.length ? r + s.slice(l) : r;
}
function __pyris_hesc(s) {
  if (typeof s !== "string") s = String(s);
  const n = s.length;
  if (n < 48) {
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i);
      if (c <= 62 && (c === 38 || c === 60 || c === 62 || c === 34 || c === 39)) return __pyris_hesc_slow(s, i);
    }
    return s;
  }
  const i = s.search(__PYRIS_HESC_RE);
  return i === -1 ? s : __pyris_hesc_slow(s, i);
}
"#);
    }
    if f.needs_hchild {
        out.push_str(r#"
function __pyris_hchild(v) {
  if (typeof v === "string") {
    const n = v.length;
    if (n < 48) {
      for (let i = 0; i < n; i++) {
        const c = v.charCodeAt(i);
        if (c <= 62 && (c === 38 || c === 60 || c === 62 || c === 34 || c === 39)) return __pyris_hesc_slow(v, i);
      }
      return v;
    }
    const i = v.search(__PYRIS_HESC_RE);
    return i === -1 ? v : __pyris_hesc_slow(v, i);
  }
  if (v == null || typeof v === "boolean") return "";
  if (typeof v === "number") return "" + v;
  if (Array.isArray(v)) {
    let r = "";
    for (let i = 0; i < v.length; i++) r += __pyris_hchild(v[i]);
    return r;
  }
  if (typeof v === "object") {
    if (v.isEscaped) return "" + v;
    return "";
  }
  return __pyris_hesc(String(v));
}
"#);
    }
    if f.needs_no_ectx_helper {
        out.push_str(
            "\nfunction __pyris_no_ectx() { throw new Error(\"This context has no ExecutionContext\"); }\n",
        );
    }
    if f.needs_auth_err_helper {
        out.push_str(r#"
function __pyris_auth_err(status, www, msg, wwwPrefix, allowRes) {
  const wv = typeof www === "string" ? www : wwwPrefix + Object.entries(www).map(([k, v]) => `${k}="${v}"`).join(",");
  if (allowRes && msg instanceof Response) {
    const h = new Headers(msg.headers);
    if (!h.has("WWW-Authenticate")) h.set("WWW-Authenticate", wv);
    return new Response(msg.body, { status: msg.status, headers: h });
  }
  if (typeof msg === "string") {
    return new Response(msg, { status, headers: { "WWW-Authenticate": wv } });
  }
  return new Response(JSON.stringify(msg), { status, headers: { "WWW-Authenticate": wv, "content-type": "application/json" } });
}
"#);
    }
    if f.needs_basic_creds_helper {
        out.push_str(r#"
const __PYRIS_BASIC_CREDS_RE = /^ *(?:[Bb][Aa][Ss][Ii][Cc]) +([A-Za-z0-9._~+/-]+=*) *$/;
const __PYRIS_BASIC_TD = new TextDecoder();
function __pyris_basic_creds(req) {
  const h = req.headers.get("authorization");
  if (!h) return null;
  const m = __PYRIS_BASIC_CREDS_RE.exec(h);
  if (!m) return null;
  let dec;
  try {
    const bin = atob(m[1]);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    dec = __PYRIS_BASIC_TD.decode(u8);
  } catch { return null; }
  const idx = dec.indexOf(":");
  if (idx === -1 || dec.indexOf("\n") !== -1 || dec.indexOf("\r") !== -1) {
    const up = /^([^:]*):(.*)$/.exec(dec);
    return up ? [up[1], up[2]] : null;
  }
  return [dec.slice(0, idx), dec.slice(idx + 1)];
}
"#);
    }
    if f.needs_res_hdr_helper {
        out.push_str(r#"
function __pyris_res_hdr(res, k, v, append) {
  try {
    if (v === void 0) res.headers.delete(k);
    else if (append) res.headers.append(k, v);
    else res.headers.set(k, v);
    return res;
  } catch {
    const h = new Headers(res.headers);
    if (v === void 0) h.delete(k);
    else if (append) h.append(k, v);
    else h.set(k, v);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  }
}
"#);
    }
    if f.needs_set_res_helper {
        out.push_str(r#"
function __pyris_set_res(prev, next) {
  if (prev && next) {
    next = new Response(next.body, next);
    for (const [k, v] of prev.headers.entries()) {
      if (k === "content-type") continue;
      if (k === "set-cookie") { next.headers.delete("set-cookie"); for (const s of prev.headers.getSetCookie()) next.headers.append("set-cookie", s); }
      else next.headers.set(k, v);
    }
  }
  return next;
}
"#);
    }
    if f.needs_zval_hdr_helper {
        out.push_str(r#"
const __PYRIS_ZVAL_HDR_MAPS = new WeakMap();
function __pyris_zval_hdr(req, schema) {
  const out = {};
  if (schema && (typeof schema === "object" || typeof schema === "function") && ("_def" in schema || "_zod" in schema)) {
    let km = __PYRIS_ZVAL_HDR_MAPS.get(schema);
    if (km === void 0) {
      const sh = "in" in schema && schema.in ? schema.in.shape : schema.shape;
      if (sh && typeof sh === "object") {
        let hasUpper = false;
        const m = Object.create(null);
        for (const k of Object.keys(sh)) {
          const lk = k.toLowerCase();
          m[lk] = k;
          if (lk !== k) hasUpper = true;
        }
        km = hasUpper ? m : null;
      } else {
        km = null;
      }
      __PYRIS_ZVAL_HDR_MAPS.set(schema, km);
    }
    if (km !== null) {
      req.headers.forEach((v, k) => { out[km[k] || k] = v; });
      return out;
    }
  }
  req.headers.forEach((v, k) => { out[k] = v; });
  return out;
}
"#);
    }
    if f.needs_zval_form_helper {
        out.push_str(r#"
async function __pyris_zval_form(req) {
  const ct = req.headers.get("content-type");
  const mt = ct ? ct.split(";")[0].trim().toLowerCase() : "";
  if (mt !== "multipart/form-data" && mt !== "application/x-www-form-urlencoded") return {};
  let fd;
  try {
    fd = await req.formData();
  } catch (e) {
    return { __pyris_form_err: "Malformed FormData request. " + (e instanceof Error ? e.message : String(e)) };
  }
  const form = Object.create(null);
  fd.forEach((v, k) => {
    if (k.endsWith("[]")) (form[k] ??= []).push(v);
    else if (Array.isArray(form[k])) form[k].push(v);
    else if (Object.hasOwn(form, k)) form[k] = [form[k], v];
    else form[k] = v;
  });
  return form;
}
"#);
    }
    if f.needs_dh_val_helper {
        out.push_str(r#"
async function __pyris_dh_val(schema, val, slot, failures) {
  let r = schema["~standard"].validate(val);
  if (r instanceof Promise) r = await r;
  if (r.issues) {
    failures.push({
      slot,
      issues: r.issues.map(({ message, path }) =>
        path ? { message, path: path.map((p) => String(typeof p === "object" ? p.key : p)).join(".") } : { message }
      ),
    });
    return void 0;
  }
  return r.value;
}
"#);
    }
    if f.needs_dh_resp_helper {
        out.push_str(r#"
async function __pyris_dh_resp(schema, val, t) {
  if (typeof schema === "function" && !("~standard" in schema)) {
    let r = schema(val);
    if (r instanceof Promise) r = await r;
    return [JSON.stringify(r), 200];
  }
  let r = schema["~standard"].validate(val);
  if (r instanceof Promise) r = await r;
  if (r.issues) {
    if (t) throw typeof t === "function" ? new t(500, { res: new Response('{"error":"Response validation failed"}', { status: 500, headers: { "content-type": "application/json; charset=UTF-8" } }) }) : Object.assign(new Error(""), { status: 500, getResponse: () => new Response('{"error":"Response validation failed"}', { status: 500, headers: { "content-type": "application/json; charset=UTF-8" } }) });
    return ['{"error":"Response validation failed"}', 500];
  }
  return [JSON.stringify(r.value), 200];
}
"#);
    }
    if f.needs_hattr {
        out.push_str(r#"
function __pyris_hattr(k, v) {
  if (v == null) return "";
  if (typeof v === "string") return " " + k + "=\"" + __pyris_hesc(v) + "\"";
  if (typeof v === "number" || (v instanceof String && v.isEscaped)) return " " + k + "=\"" + v + "\"";
  return " " + k + "=\"" + __pyris_hesc(String(v)) + "\"";
}
"#);
    }
    if f.needs_hesc_dec {
        out.push_str(r#"
const __PYRIS_HDEC_RE = /[&<>"'%]/;
function __pyris_hesc_dec(s) {
  if (!__PYRIS_HDEC_RE.test(s)) return s;
  if (s.indexOf("%") !== -1) { try { s = decodeURIComponent(s); } catch {} }
  const n = s.length;
  if (n < 48) {
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i);
      if (c <= 62 && (c === 38 || c === 60 || c === 62 || c === 34 || c === 39)) return __pyris_hesc_slow(s, i);
    }
    return s;
  }
  const i = s.search(__PYRIS_HESC_RE);
  return i === -1 ? s : __pyris_hesc_slow(s, i);
}
"#);
    }
    if f.needs_hmap {
        out.push_str(r#"
function __pyris_hmap(a, f) {
  let r = "";
  for (let i = 0, n = a.length; i < n; i++) r += f(a[i], i);
  return r;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Digits) {
        out.push_str(r#"
const __PYRIS_DIGITS_RE = /^[0-9]+$/;
function __pyris_is_digits(s) { return __PYRIS_DIGITS_RE.test(s); }
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Hex) {
        out.push_str(r#"
const __PYRIS_HEX_RE = /^[0-9a-fA-F]+$/;
function __pyris_is_hex(s) { return __PYRIS_HEX_RE.test(s); }
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::HexLower) {
        out.push_str(r#"
const __PYRIS_HEX_LOWER_RE = /^[0-9a-f]+$/;
function __pyris_is_hex_lower(s) { return __PYRIS_HEX_LOWER_RE.test(s); }
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Slug) {
        out.push_str(r#"
const __PYRIS_SLUG_RE = /^[a-z0-9-]+$/;
function __pyris_is_slug(s) { return __PYRIS_SLUG_RE.test(s); }
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Word) {
        out.push_str(r#"
const __PYRIS_WORD_RE = /^\w+$/;
function __pyris_is_word(s) { return __PYRIS_WORD_RE.test(s); }
"#);
    }
    if f.needs_query_helper
        || f.needs_queries_helper
        || f.needs_query_val_helper
        || f.needs_query_all_helper
        || f.needs_queries_all_helper
        || f.needs_query_obj_helper
    {
        out.push_str("\nconst __PYRIS_QDEC_RE = /[+%]/;\n");
    }
    if f.needs_query_helper {
        out.push_str(r#"
function __pyris_query(url, qs, key) {
  if (qs === -1) return undefined;
  const len = url.length, klen = key.length;
  let idx = url.indexOf(key, qs + 1);
  while (idx !== -1) {
    if (idx === qs + 1 || url.charCodeAt(idx - 1) === 38) {
      const after = idx + klen;
      if (after === len || url.charCodeAt(after) === 38) return "";
      if (url.charCodeAt(after) === 61) {
        let amp = url.indexOf("&", after + 1);
        if (amp === -1) amp = len;
        const raw = url.slice(after + 1, amp);
        if (!__PYRIS_QDEC_RE.test(raw)) return raw;
        try { return decodeURIComponent(raw.replace(/\+/g, " ")); } catch { return raw; }
      }
    }
    idx = idx < len ? url.indexOf(key, idx + 1) : -1;
  }
  return undefined;
}
"#);
    }
    if f.needs_queries_helper {
        out.push_str(r#"
function __pyris_queries(url, qs, key) {
  if (qs === -1) return undefined;
  let out;
  const len = url.length, klen = key.length;
  let idx = url.indexOf(key, qs + 1);
  while (idx !== -1) {
    if (idx === qs + 1 || url.charCodeAt(idx - 1) === 38) {
      const after = idx + klen;
      const ch = after < len ? url.charCodeAt(after) : -1;
      if (ch === 61) {
        let amp = url.indexOf("&", after + 1);
        if (amp === -1) amp = len;
        const raw = url.slice(after + 1, amp);
        let val = raw;
        if (__PYRIS_QDEC_RE.test(raw)) { try { val = decodeURIComponent(raw.replace(/\+/g, " ")); } catch {} }
        if (out === undefined) out = [val];
        else out.push(val);
        idx = amp < len ? url.indexOf(key, amp + 1) : -1;
        continue;
      } else if ((ch === 38 || ch === -1) && klen > 0) {
        if (out === undefined) out = [""];
        else out.push("");
        idx = after < len ? url.indexOf(key, after + 1) : -1;
        continue;
      }
    }
    idx = idx < len ? url.indexOf(key, idx + 1) : -1;
  }
  return out;
}
"#);
    }
    if f.needs_hdr_dyn_helper {
        out.push_str(r#"
function __pyris_hdr(req, key) {
  return key === undefined ? Object.fromEntries(req.headers) : (req.headers.get(key) ?? undefined);
}
"#);
    }
    if f.needs_query_dyn_helper {
        out.push_str(r#"
function __pyris_q_dyn(url, qs, key) {
  if (key === undefined) return __pyris_query_all(url, qs);
  if (qs === -1) return undefined;
  const k = String(key);
  if (k.length > 0 && !/[&=%+ ]/.test(k)) {
    const r = __pyris_query(url, qs, k);
    if (r !== undefined || url.indexOf("%", qs + 1) === -1) return r;
  }
  const v = new URLSearchParams(url.slice(qs + 1)).get(k);
  return v === null ? undefined : v;
}
"#);
    }
    if f.needs_queries_dyn_helper {
        out.push_str(r#"
function __pyris_qs_dyn(url, qs, key) {
  if (key === undefined) return __pyris_queries_all(url, qs);
  if (qs === -1) return undefined;
  const k = String(key);
  if (k.length > 0 && !/[&=%+ ]/.test(k) && url.indexOf("%", qs + 1) === -1) return __pyris_queries(url, qs, k);
  const arr = new URLSearchParams(url.slice(qs + 1)).getAll(k);
  return arr.length > 0 ? arr : undefined;
}
"#);
    }
    if f.needs_cookie_dyn_helper {
        out.push_str(r#"
function __pyris_cookie_dyn(req, key) {
  return key === undefined ? __pyris_cookies_obj(req) : __pyris_get_cookie(req, String(key));
}
"#);
    }
    if f.needs_query_val_helper {
        out.push_str(r#"
function __pyris_query_val(url, qs, key) {
  if (qs === -1) return undefined;
  const len = url.length, klen = key.length;
  let first = undefined, arr = undefined;
  let idx = url.indexOf(key, qs + 1);
  while (idx !== -1) {
    if (idx === qs + 1 || url.charCodeAt(idx - 1) === 38) {
      const after = idx + klen;
      const ch = after < len ? url.charCodeAt(after) : -1;
      if (ch === 61 || ((ch === 38 || ch === -1) && klen > 0)) {
        let v, nextPos;
        if (ch !== 61) {
          v = "";
          nextPos = after + 1;
        } else {
          let amp = url.indexOf("&", after + 1);
          if (amp === -1) amp = len;
          const raw = url.slice(after + 1, amp);
          if (!__PYRIS_QDEC_RE.test(raw)) v = raw;
          else { try { v = decodeURIComponent(raw.replace(/\+/g, " ")); } catch { v = raw; } }
          nextPos = amp + 1;
        }
        if (first === undefined) first = v;
        else if (arr === undefined) arr = [first, v];
        else arr.push(v);
        idx = nextPos <= len ? url.indexOf(key, nextPos) : -1;
        continue;
      }
    }
    idx = idx < len ? url.indexOf(key, idx + 1) : -1;
  }
  return arr !== undefined ? arr : first;
}
"#);
    }
    if f.needs_query_all_helper {
        out.push_str(r#"
function __pyris_query_all(url, qs) {
  if (qs === -1) return {};
  const out = {};
  const len = url.length;
  let pos = qs + 1;
  while (pos <= len) {
    let amp = url.indexOf("&", pos);
    if (amp === -1) amp = len;
    if (amp > pos) {
      const eq = url.indexOf("=", pos);
      let rawK, rawV;
      if (eq !== -1 && eq < amp) {
        rawK = url.slice(pos, eq);
        rawV = url.slice(eq + 1, amp);
      } else {
        rawK = url.slice(pos, amp);
        rawV = "";
      }
      let k = rawK;
      if (__PYRIS_QDEC_RE.test(rawK)) {
        try { k = decodeURIComponent(rawK.replace(/\+/g, " ")); } catch {}
      }
      if (!Object.prototype.hasOwnProperty.call(out, k)) {
        let v = rawV;
        if (__PYRIS_QDEC_RE.test(rawV)) {
          try { v = decodeURIComponent(rawV.replace(/\+/g, " ")); } catch {}
        }
        out[k] = v;
      }
    }
    pos = amp + 1;
  }
  return out;
}
"#);
    }
    if f.needs_queries_all_helper {
        out.push_str(r#"
function __pyris_queries_all(url, qs) {
  if (qs === -1) return {};
  const out = {};
  const len = url.length;
  let pos = qs + 1;
  while (pos <= len) {
    let amp = url.indexOf("&", pos);
    if (amp === -1) amp = len;
    if (amp > pos) {
      const eq = url.indexOf("=", pos);
      let rawK, rawV;
      if (eq !== -1 && eq < amp) {
        rawK = url.slice(pos, eq);
        rawV = url.slice(eq + 1, amp);
      } else {
        rawK = url.slice(pos, amp);
        rawV = "";
      }
      let k = rawK;
      if (__PYRIS_QDEC_RE.test(rawK)) {
        try { k = decodeURIComponent(rawK.replace(/\+/g, " ")); } catch {}
      }
      let v = rawV;
      if (__PYRIS_QDEC_RE.test(rawV)) {
        try { v = decodeURIComponent(rawV.replace(/\+/g, " ")); } catch {}
      }
      if (Object.prototype.hasOwnProperty.call(out, k)) out[k].push(v);
      else out[k] = [v];
    }
    pos = amp + 1;
  }
  return out;
}
"#);
    }
    if f.needs_parse_body_helper {
        out.push_str(r#"
async function __pyris_parse_body(req) {
  const ct = req.headers.get("content-type") || "";
  const out = {};
  if (ct.includes("multipart/form-data") || ct.includes("application/x-www-form-urlencoded")) {
    const fd = await req.formData();
    fd.forEach((value, key) => {
      if (key in out) {
        if (Array.isArray(out[key])) out[key].push(value);
        else out[key] = [out[key], value];
      } else {
        out[key] = value;
      }
    });
  }
  return out;
}
"#);
    }
    if f.needs_query_obj_helper {
        out.push_str(r#"
function __pyris_query_obj(url, qs) {
  if (qs === -1) return {};
  const out = {};
  const len = url.length;
  let pos = qs + 1;
  while (pos <= len) {
    let amp = url.indexOf("&", pos);
    if (amp === -1) amp = len;
    if (amp > pos) {
      const eq = url.indexOf("=", pos);
      let rawK, rawV;
      if (eq !== -1 && eq < amp) {
        rawK = url.slice(pos, eq);
        rawV = url.slice(eq + 1, amp);
      } else {
        rawK = url.slice(pos, amp);
        rawV = "";
      }
      let k = rawK;
      if (__PYRIS_QDEC_RE.test(rawK)) {
        try { k = decodeURIComponent(rawK.replace(/\+/g, " ")); } catch {}
      }
      let v = rawV;
      if (__PYRIS_QDEC_RE.test(rawV)) {
        try { v = decodeURIComponent(rawV.replace(/\+/g, " ")); } catch {}
      }
      if (Object.prototype.hasOwnProperty.call(out, k)) {
        const cur = out[k];
        if (Array.isArray(cur)) cur.push(v);
        else out[k] = [cur, v];
      } else {
        out[k] = v;
      }
    }
    pos = amp + 1;
  }
  return out;
}
"#);
    }
    if f.needs_cookie_helper {
        out.push_str(r#"
function __pyris_get_cookie(req, name) {
  const header = req.headers.get("cookie");
  if (!header) return undefined;
  const nlen = name.length;
  if (!nlen) return undefined;
  const len = header.length;
  let idx = header.indexOf(name);
  while (idx !== -1) {
    let b = idx - 1;
    while (b >= 0 && header.charCodeAt(b) <= 32) b--;
    if (b < 0 || header.charCodeAt(b) === 59) {
      let eq = idx + nlen;
      while (eq < len && header.charCodeAt(eq) <= 32) eq++;
      if (eq < len && header.charCodeAt(eq) === 61) {
        let semi = header.indexOf(";", eq + 1);
        if (semi === -1) semi = len;
        let vs = eq + 1, ve = semi;
        while (vs < ve && header.charCodeAt(vs) <= 32) vs++;
        while (ve > vs && header.charCodeAt(ve - 1) <= 32) ve--;
        if (ve - vs >= 2 && header.charCodeAt(vs) === 34 && header.charCodeAt(ve - 1) === 34) {
          vs++; ve--;
        }
        const v = header.slice(vs, ve);
        if (v.indexOf("%") !== -1) {
          try { return decodeURIComponent(v); } catch {}
        }
        return v;
      }
    }
    idx = header.indexOf(name, idx + 1);
  }
  return undefined;
}
"#);
    }
    if f.needs_signed_cookie_helper {
        out.push_str(r##"
const __PYRIS_SC_KEYS = new Map();
const __PYRIS_SC_ENC = new TextEncoder();
function __pyris_sc_key(secret) {
  if (typeof secret === "string") {
    let k = __PYRIS_SC_KEYS.get(secret);
    if (!k) {
      k = crypto.subtle.importKey("raw", __PYRIS_SC_ENC.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
      __PYRIS_SC_KEYS.set(secret, k);
    }
    return k;
  }
  return crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
function __pyris_sc_data(name, val) {
  const enc = __PYRIS_SC_ENC.encode(name + "=" + val);
  const buf = new Uint8Array(enc.length + 1);
  buf[0] = 255;
  buf.set(enc, 1);
  return buf;
}
async function __pyris_sign_cookie(name, val, secret, attrs) {
  const key = await __pyris_sc_key(secret);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, __pyris_sc_data(name, val)));
  let bin = "";
  for (let i = 0; i < sig.length; i++) bin += String.fromCharCode(sig[i]);
  return name + "=" + encodeURIComponent(val + "." + btoa(bin)) + attrs;
}
async function __pyris_verify_sc(sigB64, name, val, key) {
  try {
    const bin = atob(sigB64);
    const sig = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) sig[i] = bin.charCodeAt(i);
    return (await crypto.subtle.verify({ name: "HMAC", hash: "SHA-256" }, key, sig, __pyris_sc_data(name, val))) ? val : false;
  } catch {
    return false;
  }
}
async function __pyris_get_signed_cookie(req, secret, name) {
  const raw = __pyris_get_cookie(req, name);
  if (raw === undefined) return undefined;
  const dot = raw.lastIndexOf(".");
  if (dot < 0) return undefined;
  const val = raw.slice(0, dot);
  const sig = raw.slice(dot + 1);
  if (sig.length !== 44 || sig.charCodeAt(43) !== 61) return undefined;
  return __pyris_verify_sc(sig, name, val, await __pyris_sc_key(secret));
}
async function __pyris_get_signed_cookies(req, secret) {
  if (!req.headers.get("cookie")) return {};
  const all = __pyris_cookies_obj(req);
  const out = Object.create(null);
  const key = await __pyris_sc_key(secret);
  for (const k in all) {
    const raw = all[k];
    const dot = raw.lastIndexOf(".");
    if (dot < 0) continue;
    const val = raw.slice(0, dot);
    const sig = raw.slice(dot + 1);
    if (sig.length !== 44 || sig.charCodeAt(43) !== 61) continue;
    out[k] = await __pyris_verify_sc(sig, k, val, key);
  }
  return out;
}
"##);
    }
    if f.needs_stream_helper {
        out.push_str(r##"
const __PYRIS_STR_ENC = new TextEncoder();
class __PyrisStream {
  constructor(c) {
    this._c = c;
    this._ab = [];
    this.aborted = false;
    this.closed = false;
  }
  async write(input) {
    if (this.closed || this.aborted) return this;
    try {
      this._c.enqueue(typeof input === "string" ? __PYRIS_STR_ENC.encode(input) : input);
    } catch {}
    return this;
  }
  async writeln(input) {
    return this.write(input + "\n");
  }
  sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }
  async close() {
    if (!this.closed) {
      this.closed = true;
      try { this._c.close(); } catch {}
    }
  }
  async pipe(body) {
    const r = body.getReader();
    try {
      for (;;) {
        const { done, value } = await r.read();
        if (done) break;
        if (!this.closed && !this.aborted) this._c.enqueue(value);
      }
    } finally {
      r.releaseLock();
    }
  }
  onAbort(fn) {
    this._ab.push(fn);
  }
  abort() {
    if (!this.aborted) {
      this.aborted = true;
      for (let i = 0; i < this._ab.length; i++) {
        try { Promise.resolve(this._ab[i]()).catch(() => {}); } catch {}
      }
    }
  }
}
function __pyris_stream(cb, onError) {
  let s;
  const rs = new ReadableStream({
    start(c) { s = new __PyrisStream(c); },
    cancel() { if (s && !s.closed) s.abort(); }
  });
  (async () => {
    try {
      await cb(s);
    } catch (e) {
      if (e === void 0) {} else if (e instanceof Error && onError) await onError(e, s);
      else console.error(e);
    } finally {
      s.close();
    }
  })();
  return rs;
}
"##);
    }
    if f.needs_sse_stream_helper {
        out.push_str(r##"
class __PyrisSSEStream extends __PyrisStream {
  async writeSSE(message) {
    const d = typeof message.data === "string" ? message.data : String(await message.data);
    const dataLines = d.indexOf("\n") === -1 && d.indexOf("\r") === -1
      ? "data: " + d
      : d.split(/\r\n|\r|\n/).map((l) => "data: " + l).join("\n");
    if (message.event && /[\r\n]/.test(String(message.event))) throw new Error("event must not contain \"\\r\" or \"\\n\"");
    if (message.id && /[\r\n]/.test(String(message.id))) throw new Error("id must not contain \"\\r\" or \"\\n\"");
    if (message.retry && /[\r\n]/.test(String(message.retry))) throw new Error("retry must not contain \"\\r\" or \"\\n\"");
    let out = "";
    if (message.event) out += "event: " + message.event + "\n";
    out += dataLines;
    if (message.id !== void 0) out += "\nid: " + message.id;
    if (message.retry !== void 0) out += "\nretry: " + message.retry;
    await this.write(out + "\n\n");
  }
}
function __pyris_stream_sse(cb, onError) {
  let s;
  const rs = new ReadableStream({
    start(c) { s = new __PyrisSSEStream(c); },
    cancel() { if (s && !s.closed) s.abort(); }
  });
  (async () => {
    try {
      await cb(s);
    } catch (e) {
      if (e instanceof Error && onError) {
        await onError(e, s);
        await s.writeSSE({ event: "error", data: e.message });
      } else console.error(e);
    } finally {
      s.close();
    }
  })();
  return rs;
}
"##);
    }
    if f.needs_runtime_key_helper {
        out.push_str(r##"
const __PYRIS_RUNTIME_KEY = (() => {
  const g = globalThis;
  if (typeof navigator !== "undefined" && typeof navigator.userAgent === "string") {
    const ua = navigator.userAgent;
    if (ua.startsWith("Deno")) return "deno";
    if (ua.startsWith("Bun")) return "bun";
    if (ua.startsWith("Ant")) return "ant";
    if (ua.startsWith("Cloudflare-Workers")) return "workerd";
    if (ua.startsWith("Node.js")) return "node";
  }
  if (typeof g?.EdgeRuntime === "string") return "edge-light";
  if (g?.fastly !== void 0) return "fastly";
  if (g?.process?.release?.name === "node") return "node";
  return "other";
})();
"##);
    }
    if f.needs_env_helper {
        out.push_str(r##"
function __pyris_env(env, rt) {
  const r = rt ?? __PYRIS_RUNTIME_KEY;
  if (r === "workerd") return env;
  if (r === "bun" || r === "node" || r === "ant" || r === "edge-light") return globalThis?.process?.env;
  if (r === "deno") return Deno.env.toObject();
  if (r === "fastly" || r === "other") return {};
  throw new TypeError("Unknown runtime: " + r);
}
"##);
    }
    if f.needs_proxy_helper {
        out.push_str(r##"
const __PYRIS_HOP_HDRS = ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"];
const __PYRIS_TOK_RE = /^[!#$%&'*+\-.0-9A-Z^_`a-z|~]+$/;
async function __pyris_proxy(input, proxyInit) {
  let raw, customFetch, strict = false, rest;
  if (proxyInit instanceof Request) {
    raw = proxyInit;
  } else if (proxyInit) {
    ({ raw, customFetch, strictConnectionProcessing: strict = false, ...rest } = proxyInit);
  }
  let init;
  if (raw) {
    const headers = new Headers(raw.headers);
    if (strict) {
      const cv = headers.get("connection");
      if (cv) {
        const names = cv.split(",").map((h) => h.trim());
        const bad = names.filter((h) => !__PYRIS_TOK_RE.test(h));
        if (bad.length > 0) {
          const msg = "Invalid Connection header value: " + bad.join(", ");
          throw Object.assign(new Error(msg), { status: 400, getResponse: () => new Response(msg, { status: 400 }) });
        }
        for (let i = 0; i < names.length; i++) headers.delete(names[i]);
      }
    }
    for (let i = 0; i < __PYRIS_HOP_HDRS.length; i++) headers.delete(__PYRIS_HOP_HDRS[i]);
    init = { method: raw.method, body: raw.body, duplex: raw.body ? "half" : void 0, headers, signal: raw.signal };
  }
  if (rest) {
    if (rest.headers && !Array.isArray(rest.headers) && !(rest.headers instanceof Headers)) {
      const h = new Headers();
      for (const [k, v] of Object.entries(rest.headers)) {
        if (v == null) h.delete(k);
        else h.set(k, v);
      }
      rest.headers = h;
    }
    init = init ? { ...init, ...rest } : rest;
  }
  const req = new Request(input, init);
  req.headers.delete("transfer-encoding");
  req.headers.delete("keep-alive");
  req.headers.delete("accept-encoding");
  const res = await (customFetch || fetch)(req);
  const resHeaders = new Headers(res.headers);
  const cv = resHeaders.get("connection");
  if (cv) {
    const parts = cv.split(",");
    for (let i = 0; i < parts.length; i++) {
      const h = parts[i].trim();
      if (__PYRIS_TOK_RE.test(h)) resHeaders.delete(h);
    }
  }
  for (let i = 0; i < __PYRIS_HOP_HDRS.length; i++) resHeaders.delete(__PYRIS_HOP_HDRS[i]);
  if (resHeaders.has("content-encoding")) {
    resHeaders.delete("content-encoding");
    resHeaders.delete("content-length");
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: resHeaders });
}
"##);
    }
    if f.needs_accepts_helper {
        out.push_str(r##"
function __pyris_accepts(req, opts) {
  const h = req.headers.get(opts.header);
  if (!h) return opts.default;
  const len = h.length;
  if (!opts.match && h.indexOf(",") === -1 && h.indexOf(";") === -1) {
    let s = 0, e = len;
    while (s < e) { const c = h.charCodeAt(s); if (c !== 32 && c !== 9 && c !== 10 && c !== 13) break; s++; }
    while (e > s) { const c = h.charCodeAt(e - 1); if (c !== 32 && c !== 9 && c !== 10 && c !== 13) break; e--; }
    if (s === e) return opts.default;
    const al = (s === 0 && e === len ? h : h.slice(s, e)).toLowerCase();
    if (al === "*/*" || al === "*") return opts.default;
    const sup = opts.supports;
    if (al.endsWith("/*")) {
      const am = al.slice(0, al.indexOf("/"));
      for (let i = 0; i < sup.length; i++) {
        const sl = sup[i].toLowerCase();
        const k = sl.indexOf("/");
        if ((k === -1 ? sl : sl.slice(0, k)) === am) return sup[i];
      }
      return opts.default;
    }
    for (let i = 0; i < sup.length; i++) if (sup[i].toLowerCase() === al) return sup[i];
    return opts.default;
  }
  const ws = (c) => c === 32 || c === 9 || c === 10 || c === 13;
  const cws = (i) => { while (i < len && ws(h.charCodeAt(i))) i++; return i; };
  const tws = (i) => { while (i > 0 && ws(h.charCodeAt(i - 1))) i--; return i; };
  const skipP = (i) => {
    while (i < len) { const c = h.charCodeAt(i); if (c === 59) return [i + 1, true]; if (c === 44) return [i + 1, false]; i++; }
    return [i, false];
  };
  const vals = [];
  let i = 0, reqSort = false, lastA;
  while (i < len) {
    const a = { type: "", params: Object.create(null), q: 1 };
    const st = cws(i);
    i = st;
    let done = false;
    while (i < len) {
      const c = h.charCodeAt(i);
      if (c === 59 || c === 44) {
        a.type = h.slice(st, tws(i));
        i++;
        if (c === 44) { done = true; break; }
        if (!a.type) {
          let iq = false;
          while (i < len) { const ch = h.charCodeAt(i); if (iq && ch === 92) i++; else if (ch === 34) iq = !iq; else if (!iq && ch === 44) { i++; break; } i++; }
          done = true;
        }
        break;
      }
      i++;
    }
    if (!done && !a.type) { a.type = h.slice(st, tws(len)); i = len; done = true; }
    if (!done) {
      while (i < len) {
        let ps = cws(i), j = ps, key, val, hn = false;
        while (j < len) {
          const c = h.charCodeAt(j);
          if (c === 61) { key = h.slice(ps, tws(j)); j++; break; }
          if (c === 59) { i = j + 1; hn = true; key = undefined; break; }
          if (c === 44) { i = j + 1; hn = false; key = undefined; break; }
          j++;
        }
        if (key === undefined) { if (j >= len) i = j; }
        else {
          j = cws(j);
          if (h.charCodeAt(j) === 61) {
            const sr = skipP(j + 1); i = sr[0]; hn = sr[1];
          } else {
            let iq = false, vs = j;
            while (j < len) {
              const c = h.charCodeAt(j);
              if (iq && c === 92) j++;
              else if (c === 34) {
                if (iq) {
                  let ni = cws(j + 1), nc = h.charCodeAt(ni);
                  if (ni < len && nc !== 59 && nc !== 44) { const sr = skipP(ni); i = sr[0]; hn = sr[1]; val = undefined; break; }
                  val = h.slice(vs + 1, j);
                  if (val.includes("\\")) val = val.replace(/\\(.)/g, "$1");
                  if (nc === 44) { i = ni + 1; hn = false; break; }
                  if (nc === 59) { hn = true; ni++; }
                  i = ni; break;
                }
                iq = true;
              } else if (!iq && (c === 59 || c === 44)) {
                val = h.slice(vs, tws(j));
                if (c === 59) hn = true;
                i = j + 1; break;
              }
              j++;
            }
            if (j >= len) { if (val === undefined) val = h.slice(vs, tws(j)); i = j; }
          }
          if (key && val) a.params[key] = val;
        }
        if (!hn) break;
      }
    }
    if (a.type) {
      const qv = a.params.q ?? a.params.Q;
      let q = 1;
      if (qv !== undefined && qv !== "") {
        if (qv === "NaN") q = 0;
        else { const n = Number(qv); q = Number.isNaN(n) ? 1 : n < 0 ? 0 : n > 1 ? 1 : n; }
      }
      a.q = q;
      vals.push(a);
      if (lastA && lastA.q < q) reqSort = true;
      lastA = a;
    }
  }
  if (reqSort) vals.sort((a, b) => b.q - a.q);
  if (opts.match) return opts.match(vals, opts);
  const spec = (t) => (t === "*/*" || t === "*") ? 1 : t.endsWith("/*") ? 2 : 3;
  const exact = new Set();
  const pos = [];
  for (let k = 0; k < vals.length; k++) {
    const v = vals[k];
    if (spec(v.type) === 3) exact.add(v.type.toLowerCase());
    if (v.q > 0) pos.push(v);
  }
  pos.sort((a, b) => (b.q !== a.q ? b.q - a.q : spec(b.type) - spec(a.type)));
  const sup = opts.supports;
  for (let k = 0; k < pos.length; k++) {
    const at = pos[k].type.toLowerCase();
    if (at === "*/*" || at === "*") continue;
    const isWild = at.endsWith("/*");
    const am = isWild ? at.slice(0, at.indexOf("/")) : "";
    for (let j = 0; j < sup.length; j++) {
      const sl = sup[j].toLowerCase();
      const ok = isWild
        ? ((sl.indexOf("/") === -1 ? sl : sl.slice(0, sl.indexOf("/"))) === am && !exact.has(sl))
        : (at === sl);
      if (ok) return sup[j];
    }
  }
  return opts.default;
}
"##);
    }
    if f.needs_body_limit_helper {
        out.push_str(
            r#"
async function __pyris_body_limit(req, max) {
  let size = 0;
  let buf = new Uint8Array(0);
  const reader = req.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const off = size;
    size += value.length;
    if (size > max) { reader.cancel().catch(() => {}); return null; }
    if (size > buf.length) {
      const g = new Uint8Array(Math.min(max, Math.max(size, buf.length * 2)));
      g.set(buf.subarray(0, off));
      buf = g;
    }
    buf.set(value, off);
  }
  return new Request(req, { body: buf.subarray(0, size) });
}
"#,
        );
    }
    if f.needs_logger_helper {
        out.push_str(
            r#"
function __pyris_log_end(fn, m, p, s, t, env) {
  const d = Date.now() - t;
  const e = d < 1e3 ? d + "ms" : (d < 1e6 ? Math.round(d / 1e3) + "s" : (Math.round(d / 1e3) + "s").replace(/(\d)(?=(\d\d\d)+(?!\d))/g, "$1,"));
  let st = "" + s;
  const g = globalThis;
  if (!(env && "NO_COLOR" in env) && !(typeof g.Deno?.noColor === "boolean" ? g.Deno.noColor : "NO_COLOR" in (g.process?.env ?? {}))) {
    const c = s / 100 | 0;
    if (c === 5) st = `\x1b[31m${s}\x1b[0m`;
    else if (c === 4) st = `\x1b[33m${s}\x1b[0m`;
    else if (c === 3) st = `\x1b[36m${s}\x1b[0m`;
    else if (c === 2) st = `\x1b[32m${s}\x1b[0m`;
  }
  fn(`--> ${m} ${p} ${st} ${e}`);
}
"#,
        );
    }
    if f.needs_timeout_helper {
        out.push_str(
            r#"
function __pyris_timeout(p, ms, hdr) {
  let t;
  return Promise.race([
    p,
    new Promise((res) => { t = setTimeout(() => res(typeof hdr === "function" ? hdr() : new Response("Gateway Timeout", hdr)), ms); }),
  ]).finally(() => clearTimeout(t));
}
"#,
        );
    }
    if f.needs_timing_simple_helper {
        out.push_str(
            r#"
function __pyris_timing_end(res, t0, desc, tao) {
  const v = t0 === null ? "" : (desc ? `total;dur=${(performance.now() - t0).toFixed(1)};desc="${desc}"` : `total;dur=${(performance.now() - t0).toFixed(1)}`);
  try {
    res.headers.append("Server-Timing", v);
    if (tao) res.headers.append("Timing-Allow-Origin", tao);
    return res;
  } catch {
    const h = new Headers(res.headers);
    h.append("Server-Timing", v);
    if (tao) h.append("Timing-Allow-Origin", tao);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  }
}
"#,
        );
    }
    if f.needs_timing_metrics_helper {
        out.push_str(
            r#"
function __pyris_tm_set(m, name, valDesc, desc, prec) {
  if (typeof valDesc === "number") {
    const dur = valDesc.toFixed(prec ?? 1);
    m.h.push(desc ? `${name};dur=${dur};desc="${desc.replace(/[\\"]/g, "\\$&")}"` : `${name};dur=${dur}`);
  } else {
    m.h.push(valDesc ? `${name};desc="${valDesc.replace(/[\\"]/g, "\\$&")}"` : `${name}`);
  }
}
function __pyris_tm_start(m, name, desc) {
  m.t.set(name, { d: desc, s: performance.now() });
}
function __pyris_tm_end(m, name, prec) {
  const e = m.t.get(name);
  if (!e) return;
  __pyris_tm_set(m, name, performance.now() - e.s, e.d, prec);
  m.t.delete(name);
}
async function __pyris_tm_wrap(m, name, callable, desc, prec) {
  __pyris_tm_start(m, name, desc);
  try { return await callable; } finally { __pyris_tm_end(m, name, prec); }
}
function __pyris_timing_finish(res, m, total, autoEnd, tao) {
  if (total) __pyris_tm_end(m, "total");
  if (autoEnd) m.t.forEach((_, k) => __pyris_tm_end(m, k));
  const v = m.h.join(",");
  try {
    res.headers.append("Server-Timing", v);
    if (tao) res.headers.append("Timing-Allow-Origin", tao);
    return res;
  } catch {
    const h = new Headers(res.headers);
    h.append("Server-Timing", v);
    if (tao) h.append("Timing-Allow-Origin", tao);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  }
}
"#,
        );
    }
    super::runtime_mw::emit_runtime_mw(out, f);
}

pub(super) use super::runtime_mw::DYNAMIC_FALLBACK_RUNTIME_JS;
