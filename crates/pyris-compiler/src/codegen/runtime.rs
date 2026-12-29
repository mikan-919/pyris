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
    new Promise((res) => { t = setTimeout(() => res(new Response("Gateway Timeout", hdr)), ms); }),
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
    if f.needs_etag_match_helper {
        out.push_str(
            r#"
function __pyris_etag_match(inm, expected) {
  const m = inm.match(/"[^"]*"/g);
  return m ? m.includes(expected) : false;
}
"#,
        );
    }
    if f.needs_etag_helper {
        out.push_str(
            r#"
const __PYRIS_ETAG_RETAIN = new Set(["cache-control", "content-location", "date", "etag", "expires", "vary"]);
async function __pyris_etag(res, req, weak, retained) {
  const m = req.method;
  if ((m !== "GET" && m !== "HEAD" && m !== "QUERY") || !res.ok) {
    return m === "HEAD" ? new Response(null, { status: res.status, statusText: res.statusText, headers: res.headers }) : res;
  }
  let tag = res.headers.get("etag");
  if (!tag) {
    if (!globalThis.crypto?.subtle || !res.body) {
      return m === "HEAD" ? new Response(null, { status: res.status, statusText: res.statusText, headers: res.headers }) : res;
    }
    const ab = await res.clone().arrayBuffer();
    if (ab.byteLength === 0) {
      return m === "HEAD" ? new Response(null, { status: res.status, statusText: res.statusText, headers: res.headers }) : res;
    }
    let dig;
    if (ab.byteLength <= 262144) {
      dig = await crypto.subtle.digest("SHA-1", ab);
    } else {
      const u8 = new Uint8Array(ab);
      let prev;
      for (let o = 0; o < u8.byteLength; o += 262144) {
        const part = u8.subarray(o, Math.min(o + 262144, u8.byteLength));
        if (!prev) {
          prev = await crypto.subtle.digest("SHA-1", part);
        } else {
          const merged = new Uint8Array(prev.byteLength + part.byteLength);
          merged.set(new Uint8Array(prev), 0);
          merged.set(part, prev.byteLength);
          prev = await crypto.subtle.digest("SHA-1", merged);
        }
      }
      dig = prev;
    }
    const hex = Array.prototype.map.call(new Uint8Array(dig), (x) => x.toString(16).padStart(2, "0")).join("");
    tag = weak ? `W/"${hex}"` : `"${hex}"`;
  }
  const inm = req.headers.get("if-none-match");
  if (inm !== null) {
    const exp = tag.startsWith("W/") ? tag.slice(2) : tag;
    const hit = inm === "*" || inm === exp || (inm.match(/"[^"]*"/g)?.includes(exp) ?? false);
    if (hit) {
      await res.body?.cancel();
      const ret = retained ? new Set(retained) : __PYRIS_ETAG_RETAIN;
      const h = new Headers();
      res.headers.forEach((v, k) => { if (ret.has(k.toLowerCase())) h.set(k, v); });
      h.set("etag", tag);
      return new Response(null, { status: 304, statusText: "Not Modified", headers: h });
    }
  }
  if (m === "HEAD") {
    await res.body?.cancel();
    const h = new Headers(res.headers);
    h.set("etag", tag);
    return new Response(null, { status: res.status, statusText: res.statusText, headers: h });
  }
  try {
    res.headers.set("etag", tag);
    return res;
  } catch {
    const h = new Headers(res.headers);
    h.set("etag", tag);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  }
}
"#,
        );
    }
    if f.needs_compress_helper {
        out.push_str(
            r#"
const __PYRIS_COMPRESS_CT_RE = /^\s*(?:text\/(?!event-stream(?:[;\s]|$))[^;\s]+|application\/(?:javascript|json|xml|xml-dtd|ecmascript|dart|msgpack|postscript|rtf|tar|toml|vnd\.dart|vnd\.ms-fontobject|vnd\.ms-opentype|vnd\.msgpack|wasm|x-httpd-php|x-javascript|x-msgpack|x-ns-proxy-autoconfig|x-sh|x-tar|x-virtualbox-hdd|x-virtualbox-ova|x-virtualbox-ovf|x-virtualbox-vbox|x-virtualbox-vdi|x-virtualbox-vhd|x-virtualbox-vmdk|x-www-form-urlencoded)|font\/(?:otf|ttf)|image\/(?:bmp|vnd\.adobe\.photoshop|vnd\.microsoft\.icon|vnd\.ms-dds|x-icon|x-ms-bmp)|message\/rfc822|model\/gltf-binary|x-shader\/x-fragment|x-shader\/x-vertex|[^;\s]+?\+(?:json|text|xml|yaml|msgpack))(?:[;\s]|$)/i;
const __PYRIS_NO_TRANSFORM_RE = /(?:^|,)\s*?no-transform\s*?(?:,|$)/i;
const __PYRIS_VARY_AE_RE = /(?:^|,)\s*accept-encoding\s*(?:,|$)/i;
function __pyris_select_enc(hdr, fixed) {
  if (!hdr) return null;
  if (hdr.indexOf(";") === -1 && hdr.indexOf("*") === -1) {
    const low = hdr.toLowerCase();
    if (fixed) {
      for (const p of low.split(",")) if (p.trim() === fixed) return fixed;
      return null;
    }
    let hasDeflate = false;
    for (const p of low.split(",")) {
      const t = p.trim();
      if (t === "gzip") return "gzip";
      if (t === "deflate") hasDeflate = true;
    }
    return hasDeflate ? "deflate" : null;
  }
  const parts = hdr.split(",");
  const qs = Object.create(null);
  let wildQ;
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i].trim();
    if (!seg) continue;
    const semi = seg.indexOf(";");
    const name = (semi === -1 ? seg : seg.slice(0, semi)).trim().toLowerCase();
    let q = 1;
    if (semi !== -1) {
      const m = /;\s*q\s*=\s*([0-9.]+)/i.exec(seg.slice(semi));
      if (m) q = Number(m[1]);
    }
    if (name === "*") wildQ = q;
    else if (!(name in qs)) qs[name] = q;
  }
  const cands = fixed ? [fixed] : ["gzip", "deflate"];
  let best = null, bestQ = 0;
  for (let i = 0; i < cands.length; i++) {
    const c = cands[i];
    const q = c in qs ? qs[c] : (wildQ ?? 0);
    if (q === 1) return c;
    if (q > bestQ) { best = c; bestQ = q; }
  }
  return best;
}
function __pyris_compress(res, req, fixed, threshold) {
  const isHead = req.method === "HEAD";
  const cl = res.headers.get("content-length");
  const ct = res.headers.get("content-type");
  const cc = res.headers.get("cache-control");
  if (
    res.status === 206 ||
    res.headers.has("content-encoding") ||
    res.headers.has("transfer-encoding") ||
    (cl && Number(cl) < threshold) ||
    !ct ||
    !__PYRIS_COMPRESS_CT_RE.test(ct) ||
    (cc && __PYRIS_NO_TRANSFORM_RE.test(cc))
  ) {
    return isHead ? new Response(null, { status: res.status, statusText: res.statusText, headers: res.headers }) : res;
  }
  const curVary = res.headers.get("vary");
  const needVary = curVary !== "*" && !(curVary && __PYRIS_VARY_AE_RE.test(curVary));
  const enc = __pyris_select_enc(req.headers.get("accept-encoding"), fixed);
  if (!enc || !res.body) {
    if (!needVary) {
      return isHead ? new Response(null, { status: res.status, statusText: res.statusText, headers: res.headers }) : res;
    }
    const nextVary = curVary ? `${curVary}, Accept-Encoding` : "Accept-Encoding";
    if (isHead) {
      const h = new Headers(res.headers);
      h.set("vary", nextVary);
      return new Response(null, { status: res.status, statusText: res.statusText, headers: h });
    }
    try {
      res.headers.set("vary", nextVary);
      return res;
    } catch {
      const h = new Headers(res.headers);
      h.set("vary", nextVary);
      return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
    }
  }
  const h = new Headers(res.headers);
  if (needVary) h.set("vary", curVary ? `${curVary}, Accept-Encoding` : "Accept-Encoding");
  h.delete("content-length");
  h.set("content-encoding", enc);
  const etag = h.get("etag");
  if (etag && !etag.startsWith("W/")) h.set("etag", `W/${etag}`);
  return isHead
    ? new Response(null, { status: res.status, statusText: res.statusText, headers: h })
    : new Response(res.body.pipeThrough(new CompressionStream(enc)), { status: res.status, statusText: res.statusText, headers: h });
}
"#,
        );
    }
    if f.needs_cache_helper {
        out.push_str(
            r#"
const __PYRIS_CACHE_SKIP_CC = /(?:^|,\s*)(?:private|no-(?:store|cache))(?:\s*(?:=|,|$))/i;
async function __pyris_cache_async(req, executionCtx, cacheName, wait, ccDirs, varyDirs, statusCodes, nextFn) {
  const cu = new URL("/.hono/cache", req.url);
  cu.searchParams.append("__hono_cache_key", req.url);
  cu.searchParams.append("__hono_cache_method", "GET");
  if (varyDirs) {
    for (let i = 0; i < varyDirs.length; i++) {
      const d = varyDirs[i];
      cu.searchParams.append("__hono_cache_vary", JSON.stringify([d, req.headers.get(d) ?? ""]));
    }
  }
  const ck = cu.href;
  const cs = await globalThis.caches.open(cacheName);
  const hit = await cs.match(ck);
  if (hit) return new Response(hit.body, hit);
  let res = await nextFn();
  if (statusCodes ? !statusCodes.includes(res.status) : res.status !== 200) return res;
  const rvRaw = res.headers.get("vary");
  const rv = rvRaw ? rvRaw.split(",").map((d) => d.trim().toLowerCase()).filter(Boolean) : [];
  if (ccDirs || varyDirs) {
    let h = res.headers;
    let cloned = false;
    if (ccDirs) {
      const ec = h.get("cache-control");
      const ex = ec ? ec.split(",").map((d) => d.trim().split("=", 1)[0].toLowerCase()) : [];
      for (let i = 0; i < ccDirs.length; i++) {
        const pair = ccDirs[i];
        if (!ex.includes(pair[0])) {
          if (!cloned) { h = new Headers(res.headers); cloned = true; }
          h.append("cache-control", pair[1] ? `${pair[0]}=${pair[1]}` : pair[0]);
        }
      }
    }
    if (varyDirs) {
      if (!cloned) { h = new Headers(res.headers); cloned = true; }
      if (rv.length === 0) {
        h.set("vary", varyDirs.join(", "));
      } else {
        const m = new Set(varyDirs);
        for (let i = 0; i < rv.length; i++) m.add(rv[i]);
        h.set("vary", m.has("*") ? "*" : Array.from(m).join(", "));
      }
    }
    if (cloned) res = new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  }
  const ccVal = res.headers.get("cache-control");
  if ((rv.length > 0 && (!varyDirs || rv.some((n) => !varyDirs.includes(n)))) || (!!ccVal && __PYRIS_CACHE_SKIP_CC.test(ccVal)) || res.headers.has("set-cookie")) {
    return res;
  }
  const putRes = res.clone();
  if (wait) {
    await cs.put(ck, putRes);
  } else {
    if (!executionCtx) throw new Error("This context has no ExecutionContext");
    executionCtx.waitUntil(cs.put(ck, putRes));
  }
  return res;
}
function __pyris_cache(req, executionCtx, cacheName, wait, ccDirs, varyDirs, statusCodes, nextFn) {
  if (typeof globalThis.caches === "undefined" || req.method !== "GET" || req.headers.has("authorization")) {
    return nextFn();
  }
  return __pyris_cache_async(req, executionCtx, cacheName, wait, ccDirs, varyDirs, statusCodes, nextFn);
}
"#,
        );
    }
    if f.needs_cache_warn {
        out.push_str(
            r#"const __pyris_cache_w = __pyris_cache;
if (typeof globalThis.caches === "undefined") console.log("Cache Middleware is not enabled because caches is not defined.");
"#,
        );
    }
    if f.needs_mount_helper {
        out.push_str(
            r##"
const __PYRIS_MOUNT_DOT_RE = /\/(?:\.|%2e){1,2}(?:\/|$)/i;
const __PYRIS_MOUNT_AUTH_RE = /^[^/?#]*\/\/[^/?#\\]*[?#\\]/;
const __PYRIS_MOUNT_ESC_RE = /[\\\t\n\r]/g;
function __pyris_mount_req(request, rawUrl, pathStart, q, pathname, stripLen) {
  const path = pathname.slice(stripLen) || "/";
  if (stripLen > pathname.length || path.charCodeAt(0) !== 47 || __PYRIS_MOUNT_DOT_RE.test(path) || __PYRIS_MOUNT_AUTH_RE.test(rawUrl)) {
    return new Response("Invalid mounted path", { status: 400 });
  }
  const rawPathEnd = q === -1 ? rawUrl.indexOf("#", pathStart) : q;
  const rawPath = rawPathEnd === -1 ? rawUrl : rawUrl.slice(0, rawPathEnd);
  let rts = rawPath.length;
  while (rts > 0 && rawPath.charCodeAt(rts - 1) === 47) rts--;
  const rawTrailing = rawPath.length - rts;
  if (rawTrailing > 1) {
    let pts = pathname.length;
    while (pts > 0 && pathname.charCodeAt(pts - 1) === 47) pts--;
    if (pathname.length - pts === rawTrailing - 1) {
      return new Response("Invalid mounted path", { status: 400 });
    }
  }
  if (!path.includes("%") && !__PYRIS_MOUNT_ESC_RE.test(path)) {
    __PYRIS_MOUNT_ESC_RE.lastIndex = 0;
    const nextUrl = rawUrl.slice(0, pathStart) + path + (q === -1 ? "" : rawUrl.slice(q));
    return new Request(nextUrl, request);
  }
  __PYRIS_MOUNT_ESC_RE.lastIndex = 0;
  const u = new URL(rawUrl);
  u.pathname = path.replace(__PYRIS_MOUNT_ESC_RE, encodeURIComponent);
  if (path.includes("%")) {
    let decoded;
    try { decoded = decodeURI(path); } catch {}
    if (decoded === undefined) {
      let td;
      try { td = decodeURI(u.pathname.replace(/%25/g, "%2525")); } catch { td = u.pathname; }
      if (td !== path) return new Response("Invalid mounted path", { status: 400 });
    }
  }
  return new Request(u, request);
}
"##,
        );
    }
    if f.needs_jwt_helper {
        out.push_str(
            r#"
const __PYRIS_JWT_TE = new TextEncoder();
const __PYRIS_JWT_TD = new TextDecoder();
const __PYRIS_JWT_KEYS = new Map();
function __pyris_b64u_dec(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(s.length + (4 - s.length % 4) % 4, "="));
  const u = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
  return u;
}
function __pyris_b64u_enc(u) {
  let s = "";
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function __pyris_jwt_401(req, realm, err, desc, base) {
  const r = (realm ?? req.url).replace(/[\\"]/g, "\\$&");
  const wa = `Bearer realm="${r}",error="${err}",error_description="${desc}"`;
  if (base) {
    const h = new Headers(base.headers);
    h.set("WWW-Authenticate", wa);
    return new Response("Unauthorized", { status: 401, headers: h });
  }
  return new Response("Unauthorized", { status: 401, headers: { "WWW-Authenticate": wa } });
}
async function __pyris_jwt_verify(token, secret, alg, opts) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  let header, payload, sig;
  try {
    header = JSON.parse(__PYRIS_JWT_TD.decode(__pyris_b64u_dec(parts[0])));
    payload = JSON.parse(__PYRIS_JWT_TD.decode(__pyris_b64u_dec(parts[1])));
    sig = __pyris_b64u_dec(parts[2]);
  } catch { return null; }
  if (typeof header !== "object" || header === null || header.alg !== alg || "crit" in header) return null;
  const typ = opts ? opts.typ : undefined;
  if (typ === undefined) {
    if ("typ" in header && (typeof header.typ !== "string" || header.typ.toLowerCase().replace(/^application\//, "") !== "jwt")) return null;
  } else {
    if (typeof header.typ !== "string" || header.typ.toLowerCase().replace(/^application\//, "") !== typ.toLowerCase().replace(/^application\//, "")) return null;
  }
  const now = Math.floor(Date.now() / 1e3);
  if ((!opts || opts.nbf !== false) && payload.nbf !== undefined && (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) || payload.nbf > now)) return null;
  if ((!opts || opts.exp !== false) && payload.exp !== undefined && (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= now)) return null;
  if ((!opts || opts.iat !== false) && payload.iat !== undefined && (typeof payload.iat !== "number" || !Number.isFinite(payload.iat) || now < payload.iat)) return null;
  if (opts && opts.iss !== undefined && payload.iss !== opts.iss) return null;
  if (opts && opts.aud !== undefined) {
    if (!payload.aud) return null;
    const pa = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    const expA = opts.aud;
    if (!pa.some((v) => Array.isArray(expA) ? expA.includes(v) : v === expA)) return null;
  }
  if (__pyris_b64u_enc(sig) !== parts[2]) return null;
  const hash = alg === "HS256" ? "SHA-256" : alg === "HS384" ? "SHA-384" : "SHA-512";
  const ck = alg + "\0" + secret;
  let keyP = __PYRIS_JWT_KEYS.get(ck);
  if (!keyP) {
    keyP = crypto.subtle.importKey("raw", __PYRIS_JWT_TE.encode(secret), { name: "HMAC", hash: { name: hash } }, false, ["verify"]);
    __PYRIS_JWT_KEYS.set(ck, keyP);
  }
  const ok = await crypto.subtle.verify({ name: "HMAC", hash: { name: hash } }, await keyP, sig, __PYRIS_JWT_TE.encode(parts[0] + "." + parts[1]));
  return ok ? payload : null;
}
"#,
        );
    }
    if f.needs_jwk_helper {
        out.push_str(
            r#"
const __PYRIS_JWK_KEYS = new Map();
function __pyris_jwk_alg(a) {
  switch (a) {
    case "RS256": return { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-256" } };
    case "RS384": return { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-384" } };
    case "RS512": return { name: "RSASSA-PKCS1-v1_5", hash: { name: "SHA-512" } };
    case "PS256": return { name: "RSA-PSS", hash: { name: "SHA-256" }, saltLength: 32 };
    case "PS384": return { name: "RSA-PSS", hash: { name: "SHA-384" }, saltLength: 48 };
    case "PS512": return { name: "RSA-PSS", hash: { name: "SHA-512" }, saltLength: 64 };
    case "ES256": return { name: "ECDSA", hash: { name: "SHA-256" }, namedCurve: "P-256" };
    case "ES384": return { name: "ECDSA", hash: { name: "SHA-384" }, namedCurve: "P-384" };
    case "ES512": return { name: "ECDSA", hash: { name: "SHA-512" }, namedCurve: "P-521" };
    case "EdDSA": return { name: "Ed25519", namedCurve: "Ed25519" };
    default: return null;
  }
}
async function __pyris_jwk_verify(token, keys, jwksUri, allowedAlgs, opts) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  let header, payload, sig;
  try {
    header = JSON.parse(__PYRIS_JWT_TD.decode(__pyris_b64u_dec(parts[0])));
    payload = JSON.parse(__PYRIS_JWT_TD.decode(__pyris_b64u_dec(parts[1])));
    sig = __pyris_b64u_dec(parts[2]);
  } catch { return null; }
  if (typeof header !== "object" || header === null || typeof header.alg !== "string" || "crit" in header) return null;
  const typ = opts ? opts.typ : undefined;
  if (typ === undefined) {
    if ("typ" in header && (typeof header.typ !== "string" || header.typ.toLowerCase().replace(/^application\//, "") !== "jwt")) return null;
  } else {
    if (typeof header.typ !== "string" || header.typ.toLowerCase().replace(/^application\//, "") !== typ.toLowerCase().replace(/^application\//, "")) return null;
  }
  if (!header.kid) return null;
  const alg = header.alg;
  if (alg === "HS256" || alg === "HS384" || alg === "HS512" || !allowedAlgs.includes(alg)) return null;
  const algo = __pyris_jwk_alg(alg);
  if (!algo) return null;
  let verifyKeys = keys ? [...keys] : undefined;
  if (jwksUri) {
    const res = await fetch(jwksUri);
    if (!res.ok) throw new Error(`failed to fetch JWKS from ${jwksUri}`);
    const data = await res.json();
    if (!data.keys) throw new Error('invalid JWKS response. "keys" field is missing');
    if (!Array.isArray(data.keys)) throw new Error('invalid JWKS response. "keys" field is not an array');
    verifyKeys ??= [];
    verifyKeys.push(...data.keys);
  }
  if (!verifyKeys) return null;
  const mk = verifyKeys.find((k) => k && k.kid === header.kid);
  if (!mk || (mk.alg && mk.alg !== alg)) return null;
  const now = Math.floor(Date.now() / 1e3);
  if ((!opts || opts.nbf !== false) && payload.nbf !== undefined && (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) || payload.nbf > now)) return null;
  if ((!opts || opts.exp !== false) && payload.exp !== undefined && (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= now)) return null;
  if ((!opts || opts.iat !== false) && payload.iat !== undefined && (typeof payload.iat !== "number" || !Number.isFinite(payload.iat) || now < payload.iat)) return null;
  if (opts && opts.iss !== undefined && payload.iss !== opts.iss) return null;
  if (opts && opts.aud !== undefined) {
    if (!payload.aud) return null;
    const pa = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    const expA = opts.aud;
    if (!pa.some((v) => Array.isArray(expA) ? expA.includes(v) : v === expA)) return null;
  }
  if (__pyris_b64u_enc(sig) !== parts[2]) return null;
  const ck = alg + "\0" + (mk.kty ?? "") + "\0" + (mk.crv ?? "") + "\0" + (mk.n ?? "") + "\0" + (mk.e ?? "") + "\0" + (mk.x ?? "") + "\0" + (mk.y ?? "");
  let keyP = __PYRIS_JWK_KEYS.get(ck);
  if (!keyP) {
    keyP = crypto.subtle.importKey("jwk", mk, algo, false, ["verify"]);
    __PYRIS_JWK_KEYS.set(ck, keyP);
  }
  try {
    const ok = await crypto.subtle.verify(algo, await keyP, sig, __PYRIS_JWT_TE.encode(parts[0] + "." + parts[1]));
    return ok ? payload : null;
  } catch {
    __PYRIS_JWK_KEYS.delete(ck);
    return null;
  }
}
"#,
        );
    }
    if f.needs_pretty_json_helper {
        out.push_str(
            r#"
const __PYRIS_PRETTY_JSON_RE = /^application\/(?:[a-z0-9._-]+\+)?json(?=$|[;\s])/i;
async function __pyris_pretty_json(res, space) {
  const ct = res.headers.get("content-type");
  if (!ct || !__PYRIS_PRETTY_JSON_RE.test(ct)) return res;
  let obj;
  try {
    obj = await res.clone().json();
  } catch {
    return res;
  }
  await res.body?.cancel();
  const h = new Headers(res.headers);
  h.delete("content-length");
  return new Response(JSON.stringify(obj, null, space), { status: res.status, statusText: res.statusText, headers: h });
}
"#,
        );
    }
    if f.needs_ip4_helper {
        out.push_str(
            r#"
function __pyris_ip4(s) {
  if (!s) return -1;
  if (s.length > 7 && (s.startsWith("::ffff:") || s.startsWith("::FFFF:"))) s = s.slice(7);
  const len = s.length;
  let res = 0, octs = 0, oct = 0, digs = 0, first = 0;
  for (let i = 0; i <= len; i++) {
    const c = i < len ? s.charCodeAt(i) : 46;
    if (c >= 48 && c <= 57) {
      if (digs === 0) first = c;
      else if (first === 48) return -1;
      oct = oct * 10 + c - 48;
      if (oct > 255) return -1;
      digs++;
      continue;
    }
    if (c === 58) return /^[0-9a-fA-F:]+$/.test(s) ? -2 : -1;
    if (c !== 46 || digs === 0 || octs === 4) return -1;
    res = ((res << 8) | oct) >>> 0;
    octs++;
    oct = 0;
    digs = 0;
  }
  return octs === 4 ? res : -1;
}
"#,
        );
    }
    if f.needs_language_helper {
        out.push_str(
            r#"
function __pyris_norm_lang(raw, sup, comp, ic) {
  if (!raw) return;
  const t = raw.trim();
  if (!t) return;
  const c = ic ? t.toLowerCase() : t;
  const cs = comp || sup;
  const ei = cs.indexOf(c);
  if (ei !== -1) return sup[ei];
  let bi = -1, bl = -1;
  for (let i = 0; i < cs.length; i++) {
    const cand = cs[i];
    if (cand.length < c.length && cand.length > bl && c.startsWith(cand) && c.charCodeAt(cand.length) === 45) {
      bi = i;
      bl = cand.length;
    }
  }
  return bi !== -1 ? sup[bi] : undefined;
}
function __pyris_accept_lang(hdr, sup, comp, ic) {
  if (!hdr) return;
  if (hdr.indexOf(",") === -1 && hdr.indexOf(";") === -1) return __pyris_norm_lang(hdr, sup, comp, ic);
  const parts = hdr.split(",");
  const items = [];
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    const sc = p.indexOf(";");
    const tag = (sc === -1 ? p : p.slice(0, sc)).trim();
    if (!tag) continue;
    let q = 1;
    if (sc !== -1) {
      const m = /;\s*q\s*=\s*([0-9]*\.?[0-9]+)/i.exec(p.slice(sc));
      if (m) {
        const v = parseFloat(m[1]);
        if (!Number.isNaN(v)) q = v;
      }
    }
    if (q > 0) items.push([tag, q]);
  }
  items.sort((a, b) => b[1] - a[1]);
  for (let i = 0; i < items.length; i++) {
    const r = __pyris_norm_lang(items[i][0], sup, comp, ic);
    if (r) return r;
  }
}
function __pyris_path_seg(pathname, idx) {
  let cur = 0, i = 0, len = pathname.length;
  while (i < len) {
    while (i < len && pathname.charCodeAt(i) === 47) i++;
    if (i >= len) break;
    let end = pathname.indexOf("/", i);
    if (end === -1) end = len;
    if (cur === idx) return pathname.slice(i, end);
    cur++;
    i = end + 1;
  }
}
function __pyris_detect_lang(req, url, qs, pathname, ord, sup, comp, ic, qk, ck, hk, pi) {
  for (let i = 0; i < ord.length; i++) {
    const ch = ord.charCodeAt(i);
    let r;
    if (ch === 113) r = qs > 0 ? __pyris_norm_lang(__pyris_query(url, qs, qk), sup, comp, ic) : undefined;
    else if (ch === 99) r = __pyris_norm_lang(__pyris_get_cookie(req, ck), sup, comp, ic);
    else if (ch === 104) r = __pyris_accept_lang(req.headers.get(hk), sup, comp, ic);
    else if (ch === 112) r = __pyris_norm_lang(__pyris_path_seg(pathname, pi), sup, comp, ic);
    if (r) return r;
  }
}
"#,
        );
    }
    if f.needs_cookie_obj_helper {
        out.push_str(r#"
function __pyris_cookies_obj(req) {
  const out = {};
  const header = req.headers.get("cookie");
  if (!header) return out;
  const len = header.length;
  let pos = 0;
  while (pos < len) {
    while (pos < len && header.charCodeAt(pos) <= 32) pos++;
    let semi = header.indexOf(";", pos);
    if (semi === -1) semi = len;
    const eq = header.indexOf("=", pos);
    if (eq !== -1 && eq < semi) {
      let ke = eq;
      while (ke > pos && header.charCodeAt(ke - 1) <= 32) ke--;
      if (ke > pos) {
        const k = header.slice(pos, ke);
        let vs = eq + 1, ve = semi;
        while (vs < ve && header.charCodeAt(vs) <= 32) vs++;
        while (ve > vs && header.charCodeAt(ve - 1) <= 32) ve--;
        if (ve - vs >= 2 && header.charCodeAt(vs) === 34 && header.charCodeAt(ve - 1) === 34) {
          vs++; ve--;
        }
        let v = header.slice(vs, ve);
        if (v.indexOf("%") !== -1) {
          try { v = decodeURIComponent(v); } catch {}
        }
        out[k] = v;
      }
    }
    pos = semi + 1;
  }
  return out;
}
"#);
    }

    if f.needs_context {
        if f.needs_request {
            out.push_str("\nclass __PyrisRequest {\n  constructor(raw, path, params, routePath) {\n    this.raw = raw;\n    this.path = path;\n    this._p = params;\n");
            if f.req_route_meta {
                out.push_str("    this._routePath = routePath || \"\";\n");
            }
            if f.req_validated {
                out.push_str("    this._validated = null;\n");
            }
            if f.req_validated || f.req_parse_body {
                out.push_str("    this.bodyCache = {};\n");
            }
            out.push_str("  }\n  get method() { return this.raw.method; }\n  get url() { return this.raw.url; }\n");
            if f.req_route_meta {
                out.push_str("  get routePath() { return this._routePath; }\n  get matchedRoutes() { return this._routePath ? [{ path: this._routePath, method: this.raw.method, basePath: \"\" }] : []; }\n");
            }

            if f.req_param {
                out.push_str(r#"  param(key) {
    const p = this._p;
    if (key === undefined) {
      if (!p) return {};
      const out = {};
      for (const k in p) out[k] = __pyris_decode(p[k]);
      return out;
    }
    return p ? __pyris_decode(p[key]) : undefined;
  }
"#);
            }
            if f.req_validated {
                out.push_str(r#"  addValidatedData(target, data) {
    if (this._validated === null) this._validated = {};
    this._validated[target] = data;
  }
  valid(target) {
    return this._validated ? this._validated[target] : undefined;
  }
"#);
            }
            if f.req_parse_body {
                out.push_str(r#"  async parseBody() {
    const ct = this.raw.headers.get("content-type") || "";
    const out = {};
    if (ct.includes("multipart/form-data") || ct.includes("application/x-www-form-urlencoded")) {
      const fd = this.bodyCache.formData ? await this.bodyCache.formData : await this.raw.formData();
      this.bodyCache.formData = fd;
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
            if f.req_query {
                out.push_str(r#"  query(key) {
    const u = this.raw.url;
    const qs = u.indexOf("?", 8);
    return key === undefined ? __pyris_query_all(u, qs) : __pyris_query(u, qs, key);
  }
"#);
            }
            if f.req_queries {
                out.push_str(r#"  queries(key) {
    const u = this.raw.url;
    const qs = u.indexOf("?", 8);
    return key === undefined ? __pyris_queries_all(u, qs) : __pyris_queries(u, qs, key);
  }
"#);
            }
            if f.req_header {
                out.push_str(r#"  header(name) {
    if (name === undefined) {
      const obj = {};
      this.raw.headers.forEach((v, k) => { obj[k.toLowerCase()] = v; });
      return obj;
    }
    const v = this.raw.headers.get(name);
    return v === null ? undefined : v;
  }
"#);
            }
            if f.req_body {
                out.push_str(r#"  json() { return this.raw.json(); }
  text() { return this.raw.text(); }
  arrayBuffer() { return this.raw.arrayBuffer(); }
  blob() { return this.raw.blob(); }
  formData() { return this.raw.formData(); }
"#);
            }
            out.push_str("}\n");
        }

        // Optimization 26: Trim unused fields from __PyrisContext constructor for smaller hidden class
        let ctor_params = match (f.req_route_meta, f.req_param) {
            (true, true) => "raw, path, env, executionCtx, routePath = \"\", params = null",
            (true, false) => "raw, path, env, executionCtx, routePath = \"\"",
            (false, true) => "raw, path, env, executionCtx, params = null",
            (false, false) => "raw, path, env, executionCtx",
        };
        out.push_str(&format!(
            "\nclass __PyrisContext {{\n  constructor({ctor_params}) {{\n    this._raw = raw;\n    this._path = path;\n"
        ));
        if f.req_param {
            out.push_str("    this._p = params;\n");
        }
        if f.req_route_meta {
            out.push_str("    this._routePath = routePath;\n");
        }
        if f.needs_request {
            out.push_str("    this._req = null;\n");
        }
        out.push_str("    this.env = env;\n    this._executionCtx = executionCtx;\n    this.finalized = false;\n    this._status = 200;\n    this._headers = null;\n    this._res = null;\n");
        if f.ctx_var {
            out.push_str("    this._var = null;\n");
        }
        out.push_str("  }\n");
        out.push_str(r#"  get executionCtx() {
    if (this._executionCtx) return this._executionCtx;
    throw new Error("This context has no ExecutionContext");
  }
"#);
        if f.needs_request {
            out.push_str(r#"  get req() {
    if (this._req === null) {
      this._req = new __PyrisRequest(this._raw, this._path, this._p, this._routePath);
    }
    return this._req;
  }
"#);
        }
        out.push_str(r#"  get res() {
    if (this._res === null) {
      if (this._headers !== null) {
        this._res = new Response(null, { status: 404, headers: this._headers });
        this._headers = null;
      } else {
        this._res = new Response(null, { status: 404 });
      }
    }
    return this._res;
  }
  set res(val) {
"#);
        if f.ctx_header_merge {
            out.push_str(r#"    if (this._res !== null && this._res !== val && val instanceof Response) {
      val = this._mergeHeadersObj(this._res.headers, val);
    }
"#);
        }
        out.push_str("    this._res = val;\n    this.finalized = true;\n  }\n");

        if f.ctx_header_merge {
            out.push_str(r#"  _mergeHeadersObj(srcHeaders, val) {
    const headers = val.headers;
    try {
      srcHeaders.forEach((v, k) => {
        if (!headers.has(k)) headers.set(k, v);
      });
      return val;
    } catch {
      const cloned = new Headers(headers);
      srcHeaders.forEach((v, k) => {
        if (!cloned.has(k)) cloned.set(k, v);
      });
      return new Response(val.body, {
        status: val.status,
        statusText: val.statusText,
        headers: cloned,
      });
    }
  }
"#);
        }

        if f.req_param && f.needs_request {
            out.push_str("  param(key) { return this.req.param(key); }\n");
        }
        out.push_str("  status(code) { this._status = code; }\n");

        if f.ctx_header_merge {
            out.push_str(r#"  header(name, value, options) {
    if (this.finalized && this._res) {
      let headers = this._res.headers;
      try {
        if (value === undefined) headers.delete(name);
        else if (options && options.append) headers.append(name, value);
        else headers.set(name, value);
      } catch {
        const cloned = new Headers(headers);
        if (value === undefined) cloned.delete(name);
        else if (options && options.append) cloned.append(name, value);
        else cloned.set(name, value);
        this._res = new Response(this._res.body, {
          status: this._res.status,
          statusText: this._res.statusText,
          headers: cloned,
        });
      }
      return;
    }
    if (value === undefined) {
      if (this._headers) this._headers.delete(name);
      return;
    }
    if (this._headers === null) this._headers = new Headers();
    if (options && options.append) this._headers.append(name, value);
    else this._headers.set(name, value);
  }
"#);
        }

        if f.ctx_new_response {
            out.push_str(r#"  newResponse(data, arg, headers) {
    const status = typeof arg === "number" ? arg : (arg && arg.status) ?? this._status;
    const argHeaders = typeof arg === "object" && arg !== null && "headers" in arg ? arg.headers : undefined;
    const h = this._headers || new Headers();
    this._headers = null;
    if (argHeaders) {
      const src = argHeaders instanceof Headers ? argHeaders : new Headers(argHeaders);
      src.forEach((v, k) => k === "set-cookie" ? h.append(k, v) : h.set(k, v));
    }
    if (headers) {
      for (const k in headers) {
        const v = headers[k];
        if (Array.isArray(v)) {
          h.delete(k);
          for (let i = 0; i < v.length; i++) h.append(k, v[i]);
        } else if (v !== undefined) {
          h.set(k, v);
        }
      }
    }
    let res = new Response(data, { status, headers: h });
"#);
            if f.ctx_header_merge {
                out.push_str("    if (this._res !== null) res = this._mergeHeadersObj(this._res.headers, res);\n");
            }
            out.push_str("    this._res = res;\n    this.finalized = true;\n    return res;\n  }\n");
        }

        if f.ctx_var {
            out.push_str(r#"  set(key, value) {
    if (this._var === null) this._var = {};
    this._var[key] = value;
  }
  get(key) {
    return this._var !== null && Object.hasOwn(this._var, key) ? this._var[key] : undefined;
  }
  get var() {
    return this._var || {};
  }
"#);
        }

        out.push_str(r#"  _buildHeaders(contentType, arg, extra) {
    const h = this._headers || new Headers();
    this._headers = null;
    if (arg && typeof arg === "object" && arg.headers) {
      const src = arg.headers instanceof Headers ? arg.headers : new Headers(arg.headers);
      src.forEach((v, k) => k === "set-cookie" ? h.append(k, v) : h.set(k, v));
    }
    if (contentType && !h.has("content-type")) h.set("content-type", contentType);
    if (extra) {
      let hasSpecial = false;
      for (const k in extra) {
        if (Array.isArray(extra[k]) || extra[k] === undefined) { hasSpecial = true; break; }
      }
      if (!hasSpecial) {
        for (const k in extra) h.set(k, extra[k]);
      } else {
        for (const k in extra) {
          const v = extra[k];
          if (Array.isArray(v)) {
            h.delete(k);
            for (let i = 0; i < v.length; i++) h.append(k, v[i]);
          } else if (v !== undefined) {
            h.set(k, v);
          }
        }
      }
    }
    return h;
  }
  _buildInit(contentType, status, extra) {
    const isObj = status !== null && typeof status === "object";
    const st = typeof status === "number" ? status : (isObj && status.status !== undefined ? status.status : this._status);
    const headers = this._buildHeaders(contentType, status, extra);
    return { status: st, headers };
  }
  _finalize(res) {
"#);
        if f.ctx_header_merge {
            out.push_str("    if (this._res !== null && this._res !== res) res = this._mergeHeadersObj(this._res.headers, res);\n");
        }
        out.push_str("    this._res = res;\n    this.finalized = true;\n    return res;\n  }\n");

        if f.ctx_body {
            out.push_str(r#"  body(data, status, headers) {
    if (this._headers === null && headers === undefined && (status === undefined || typeof status === "number")) {
      const st = status ?? this._status;
      return this._finalize(new Response(data, { status: st }));
    }
    return this._finalize(new Response(data, this._buildInit(null, status, headers)));
  }
"#);
        }
        if f.ctx_text {
            out.push_str(r#"  text(data, status, headers) {
    if (this._headers === null && headers === undefined && status === undefined && this._status === 200) {
      return this._finalize(new Response(data));
    }
    return this._finalize(new Response(data, this._buildInit("text/plain; charset=UTF-8", status, headers)));
  }
"#);
        }
        if f.ctx_json {
            out.push_str(r#"  json(data, status, headers) {
    const body = JSON.stringify(data);
    if (body === undefined) throw new TypeError("Value is not JSON serializable");
    if (this._headers === null && headers === undefined && (status === undefined || typeof status === "number")) {
      const st = status ?? this._status;
      return this._finalize(st === 200 ? new Response(body, __JSON_200) : new Response(body, { status: st, headers: __JSON_200.headers }));
    }
    return this._finalize(new Response(body, this._buildInit("application/json; charset=UTF-8", status, headers)));
  }
"#);
        }
        if f.ctx_html {
            out.push_str(r#"  _htmlSync(body, status, headers) {
    if (this._headers === null && headers === undefined && (status === undefined || typeof status === "number")) {
      const st = status ?? this._status;
      return this._finalize(st === 200 ? new Response(body, __HTML_200) : new Response(body, { status: st, headers: __HTML_200.headers }));
    }
    return this._finalize(new Response(body, this._buildInit("text/html; charset=UTF-8", status, headers)));
  }
  html(data, status, headers) {
    if (data && typeof data === "object") {
      return __pyris_resolve_html(data, {}).then((resolved) => this._htmlSync(resolved, status, headers));
    }
    return this._htmlSync(data == null ? "" : String(data), status, headers);
  }
"#);
        }
        if f.ctx_render {
            out.push_str(r#"  setRenderer(renderer) {
    this._renderer = renderer;
  }
  setLayout(layout) {
    this._layout = layout;
  }
  getLayout() {
    return this._layout;
  }
  render(content, ...args) {
    if (this._renderer) return this._renderer(content, ...args);
    return this.html(content);
  }
"#);
        }
        if f.ctx_redirect {
            out.push_str(r#"  redirect(location, status = 302) {
    const h = this._headers || new Headers();
    this._headers = null;
    h.set("location", location);
    return this._finalize(new Response(null, { status, headers: h }));
  }
"#);
        }
        if f.ctx_not_found {
            out.push_str("  notFound() {\n    return __pyris_not_found(this);\n  }\n");
        }
        out.push_str("}\n");
        if f.ctx_html {
            out.push_str(r#"
function __pyris_resolve_html(str, ctx, buf) {
  if (str && typeof str === "object" && !(str instanceof String)) {
    if (typeof str.then !== "function") str = str.toString();
    if (str && typeof str === "object" && typeof str.then === "function") {
      return str.then((r) => __pyris_resolve_html(r, ctx, buf));
    }
  }
  const cbs = str && str.callbacks;
  if (!cbs || !cbs.length) return Promise.resolve(str == null ? "" : String(str));
  if (buf) buf[0] += str;
  else buf = [String(str)];
  return Promise.all(cbs.map((cb) => cb({ phase: 1, buffer: buf, context: ctx }))).then((res) =>
    Promise.all(res.filter(Boolean).map((s) => __pyris_resolve_html(s, ctx, buf))).then(() => buf[0])
  );
}
"#);
        }
    }

    if f.needs_head_helper {
        out.push_str(r#"
function __pyris_to_head(res) {
  return new Response(null, { status: res.status, headers: res.headers });
}
"#);
    }

    if f.needs_single {
        if f.needs_head_helper {
            out.push_str(r#"
function __pyris_single(fn, c, isHead) {
  try {
    const r = fn(c, __pyris_noop_next);
    if (r instanceof Response) {
      return isHead ? __pyris_to_head(r) : r;
    }
    if (r && typeof r.then === "function") {
      return r.then(
        (resolved) => {
          const out = resolved instanceof Response ? resolved : (c.finalized ? c.res : __pyris_not_found(c));
          return isHead ? __pyris_to_head(out) : out;
        },
                (err) => { c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, { cause: err }); return __pyris_on_error(c.error, c); },
              );
            }
            const out = c.finalized ? c.res : __pyris_not_found(c);
            return isHead ? __pyris_to_head(out) : out;
          } catch (err) {
            c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, { cause: err });
            return __pyris_on_error(c.error, c);
          }
}
"#);
        } else {
            out.push_str(r#"
function __pyris_single(fn, c) {
  try {
    const r = fn(c, __pyris_noop_next);
    if (r instanceof Response) return r;
    if (r && typeof r.then === "function") {
      return r.then(
        (resolved) => (resolved instanceof Response ? resolved : (c.finalized ? c.res : __pyris_not_found(c))),
        (err) => { c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, { cause: err }); return __pyris_on_error(c.error, c); },
      );
    }
    return c.finalized ? c.res : __pyris_not_found(c);
  } catch (err) {
    c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, { cause: err });
    return __pyris_on_error(c.error, c);
  }
}
"#);
        }
    }

    if f.needs_compose2 {
        let head_param = if f.needs_head_helper { ", isHead" } else { "" };
        let finish_expr = if f.needs_head_helper {
            "(isHead ? __pyris_to_head(c.res) : c.res)"
        } else {
            "c.res"
        };
        out.push_str(&format!(r#"
function __pyris_compose2(h0, h1, c{head_param}) {{
  let called = false;
  const onErr = (err) => {{
    c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, {{ cause: err }});
    const er = __pyris_on_error(c.error, c);
    if (er && typeof er.then === "function") return er.then((r) => {{ if (r instanceof Response) c.res = r; }});
    if (er instanceof Response) c.res = er;
  }};
  const run1 = () => {{
    if (called) throw new Error("next() called multiple times");
    called = true;
    try {{
      const r1 = h1(c, () => {{
        if (!c.finalized) {{
          const nf = __pyris_not_found(c);
          if (nf && typeof nf.then === "function") return nf.then((r) => {{ if (r instanceof Response) c.res = r; }});
          if (nf instanceof Response) c.res = nf;
        }}
      }});
      if (r1 && typeof r1.then === "function") return r1.then((r) => {{ if (r instanceof Response) c.res = r; }}, onErr);
      if (r1 instanceof Response) c.res = r1;
    }} catch (err) {{
      return onErr(err);
    }}
  }};
  try {{
    const r0 = h0(c, run1);
    if (r0 && typeof r0.then === "function") {{
      return r0.then(
        (r) => {{ if (r instanceof Response) c.res = r; return {finish_expr}; }},
        (err) => {{ c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, {{ cause: err }}); return __pyris_on_error(c.error, c); }},
      );
    }}
    if (r0 instanceof Response) c.res = r0;
    return {finish_expr};
  }} catch (err) {{
    c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, {{ cause: err }});
    return __pyris_on_error(c.error, c);
  }}
}}
"#));
    }

    if f.needs_compose {
        let head_param = if f.needs_head_helper { ", isHead" } else { "" };
        let finish_expr = if f.needs_head_helper {
            "(isHead ? __pyris_to_head(c.res) : c.res)"
        } else {
            "c.res"
        };
        out.push_str(&format!(r#"
function __pyris_compose_head(handlers, c{head_param}) {{
  let index = -1;
  const onErr = (err) => {{
    c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, {{ cause: err }});
    const er = __pyris_on_error(c.error, c);
    if (er && typeof er.then === "function") return er.then((r) => {{ if (r instanceof Response) c.res = r; }});
    if (er instanceof Response) c.res = er;
  }};
  function dispatch(i) {{
    if (i <= index) throw new Error("next() called multiple times");
    index = i;
    if (i >= handlers.length) {{
      if (!c.finalized) {{
        const nf = __pyris_not_found(c);
        if (nf && typeof nf.then === "function") {{
          return nf.then((r) => {{ if (r instanceof Response) c.res = r; }});
        }}
        if (nf instanceof Response) c.res = nf;
      }}
      return;
    }}
    const fn = handlers[i];
    try {{
      const res = fn(c, () => dispatch(i + 1));
      if (res && typeof res.then === "function") {{
        return res.then((r) => {{ if (r instanceof Response) c.res = r; }}, onErr);
      }}
      if (res instanceof Response) c.res = res;
    }} catch (err) {{
      return onErr(err);
    }}
  }}
  try {{
    const p = dispatch(0);
    if (p && typeof p.then === "function") {{
      return p.then(
        () => {finish_expr},
        (err) => {{ c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, {{ cause: err }}); return __pyris_on_error(c.error, c); }},
      );
    }}
    return {finish_expr};
  }} catch (err) {{
    c.error = err instanceof Error ? err : new Error(typeof err === "string" ? err : void 0, {{ cause: err }});
    return __pyris_on_error(c.error, c);
  }}
}}
"#));
    }

    out.push_str(r#"
function __pyris_request(input, requestInit, env, executionCtx) {
  let req;
  if (input instanceof Request) {
    req = requestInit ? new Request(input, requestInit) : input;
  } else {
    const url = typeof input === "string" && input.startsWith("/")
      ? "http://localhost" + input
      : input;
    req = new Request(url, requestInit);
  }
  return __pyris_fetch(req, env, executionCtx);
}
"#);
}

pub(super) const DYNAMIC_FALLBACK_RUNTIME_JS: &str = r#"class __PyrisFallbackRouter {
  constructor() {
    this._routes = [];
  }
  _add(method, path, handlers) {
    const p = path.startsWith("/") || path === "*" ? path : "/" + path;
    const segs = p === "/" ? [] : p.slice(1).split("/");
    this._routes.push({ method: method.toUpperCase(), path: p, segs, handlers });
  }
  attach(app) {
    const self = this;
    for (const m of ["get", "post", "put", "delete", "patch", "options", "query", "all"]) {
      app[m] = (path, ...handlers) => { self._add(m, path, handlers); return app; };
    }
    app.on = (methods, paths, ...handlers) => {
      const ms = Array.isArray(methods) ? methods : [methods];
      const ps = Array.isArray(paths) ? paths : [paths];
      for (const m of ms) for (const p of ps) self._add(m, p, handlers);
      return app;
    };
    return app;
  }
  dispatch(method, pathname, c, isHead, globalMws) {
    const reqSegs = pathname === "/" ? [] : pathname.slice(1).split("/");
    for (let r = 0; r < this._routes.length; r++) {
      const route = this._routes[r];
      if (route.method !== "ALL" && route.method !== method) continue;
      if (route.path === pathname) {
        const chain = globalMws.length ? globalMws.concat(route.handlers) : route.handlers;
        return chain.length === 1
          ? __pyris_single(chain[0], c, isHead)
          : __pyris_compose_head(chain, c, isHead);
      }
      const segs = route.segs;
      const params = {};
      let ok = true;
      let i = 0;
      for (; i < segs.length; i++) {
        const s = segs[i];
        if (s === "*") break;
        if (i >= reqSegs.length) { ok = false; break; }
        if (s.charCodeAt(0) === 58) {
          params[s.slice(1)] = reqSegs[i];
        } else if (s !== reqSegs[i]) {
          ok = false;
          break;
        }
      }
      if (ok && (i === reqSegs.length || segs[i] === "*")) {
        c._p = params;
        const chain = globalMws.length ? globalMws.concat(route.handlers) : route.handlers;
        return chain.length === 1
          ? __pyris_single(chain[0], c, isHead)
          : __pyris_compose_head(chain, c, isHead);
      }
    }
    return null;
  }
}
"#;

