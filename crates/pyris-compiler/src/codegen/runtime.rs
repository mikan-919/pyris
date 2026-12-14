//! Tree-shaken runtime emission (`__PyrisContext`, `__PyrisRequest`, HTML & compose helpers).

use crate::trie::InlineCharClass;

use super::analysis::RuntimeFeatures;

pub(super) fn emit_runtime(out: &mut String, f: &RuntimeFeatures) {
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
function __pyris_jstr(s) {
  for (let i = 0, n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c <= 92 && (c < 32 || c === 34 || c === 92)) return JSON.stringify(s);
  }
  return '"' + s + '"';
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
function __pyris_jstr_dec_slow(s) {
  if (s.indexOf("%") !== -1) { try { s = decodeURIComponent(s); } catch {} }
  return JSON.stringify(s).slice(1, -1);
}
function __pyris_jstr_dec(s) {
  for (let i = 0, n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c <= 92 && (c < 32 || c === 34 || c === 37 || c === 92)) return __pyris_jstr_dec_slow(s);
  }
  return s;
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
function __pyris_hesc_slow(s, i) {
  let r = s.slice(0, i), l = i;
  for (let n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c > 62) continue;
    let e;
    if (c === 38) e = "&amp;";
    else if (c === 60) e = "&lt;";
    else if (c === 62) e = "&gt;";
    else if (c === 34) e = "&quot;";
    else if (c === 39) e = "&#39;";
    else continue;
    r += s.slice(l, i) + e;
    l = i + 1;
  }
  return l < s.length ? r + s.slice(l) : r;
}
function __pyris_hesc(s) {
  if (typeof s !== "string") s = String(s);
  for (let i = 0, n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c <= 62 && (c === 34 || c === 38 || c === 39 || c === 60 || c === 62)) return __pyris_hesc_slow(s, i);
  }
  return s;
}
"#);
    }
    if f.needs_hchild {
        out.push_str(r#"
function __pyris_hchild(v) {
  if (typeof v === "string") {
    for (let i = 0, n = v.length; i < n; i++) {
      const c = v.charCodeAt(i);
      if (c <= 62 && (c === 34 || c === 38 || c === 39 || c === 60 || c === 62)) return __pyris_hesc_slow(v, i);
    }
    return v;
  }
  if (v == null || typeof v === "boolean") return "";
  if (typeof v === "number") return "" + v;
  if (Array.isArray(v)) {
    let r = "";
    for (let i = 0; i < v.length; i++) r += __pyris_hchild(v[i]);
    return r;
  }
  return String(v);
}
"#);
    }
    if f.needs_hesc_dec {
        out.push_str(r#"
function __pyris_hesc_dec_slow(s) {
  if (s.indexOf("%") !== -1) { try { s = decodeURIComponent(s); } catch {} }
  return __pyris_hesc(s);
}
function __pyris_hesc_dec(s) {
  for (let i = 0, n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c <= 62 && (c === 34 || c === 37 || c === 38 || c === 39 || c === 60 || c === 62)) return __pyris_hesc_dec_slow(s);
  }
  return s;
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
function __pyris_is_digits(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return false;
  }
  return true;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Hex) {
        out.push_str(r#"
function __pyris_is_hex(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102))) return false;
  }
  return true;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::HexLower) {
        out.push_str(r#"
function __pyris_is_hex_lower(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return false;
  }
  return true;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Slug) {
        out.push_str(r#"
function __pyris_is_slug(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 45)) return false;
  }
  return true;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Word) {
        out.push_str(r#"
function __pyris_is_word(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95)) return false;
  }
  return true;
}
"#);
    }
    if f.needs_query_helper {
        out.push_str(r#"
function __pyris_query(url, qs, key) {
  if (qs === -1) return undefined;
  const len = url.length;
  const klen = key.length;
  let pos = qs + 1;
  while (pos <= len) {
    let amp = url.indexOf("&", pos);
    if (amp === -1) amp = len;
    const eq = url.indexOf("=", pos);
    const kEnd = eq !== -1 && eq < amp ? eq : amp;
    if (kEnd - pos === klen && url.startsWith(key, pos)) {
      if (eq === -1 || eq >= amp) return "";
      const raw = url.slice(eq + 1, amp);
      if (raw.indexOf("%") === -1 && raw.indexOf("+") === -1) return raw;
      try { return decodeURIComponent(raw.replace(/\+/g, " ")); } catch { return raw; }
    }
    pos = amp + 1;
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
  const len = url.length;
  const klen = key.length;
  let pos = qs + 1;
  while (pos <= len) {
    let amp = url.indexOf("&", pos);
    if (amp === -1) amp = len;
    if (amp > pos) {
      const eq = url.indexOf("=", pos);
      const kEnd = eq !== -1 && eq < amp ? eq : amp;
      if (kEnd - pos === klen && url.startsWith(key, pos)) {
        let val;
        if (eq === -1 || eq >= amp) val = "";
        else {
          const raw = url.slice(eq + 1, amp);
          if (raw.indexOf("%") === -1 && raw.indexOf("+") === -1) val = raw;
          else { try { val = decodeURIComponent(raw.replace(/\+/g, " ")); } catch { val = raw; } }
        }
        if (out === undefined) out = [val];
        else out.push(val);
      }
    }
    pos = amp + 1;
  }
  return out;
}
"#);
    }
    if f.needs_query_val_helper {
        out.push_str(r#"
function __pyris_query_val(url, qs, key) {
  if (qs === -1) return undefined;
  const len = url.length;
  const klen = key.length;
  let pos = qs + 1;
  let first = undefined;
  let arr = undefined;
  while (pos <= len) {
    let amp = url.indexOf("&", pos);
    if (amp === -1) amp = len;
    if (amp > pos) {
      const eq = url.indexOf("=", pos);
      const kEnd = eq !== -1 && eq < amp ? eq : amp;
      if (kEnd - pos === klen && url.startsWith(key, pos)) {
        let v;
        if (eq === -1 || eq >= amp) {
          v = "";
        } else {
          const raw = url.slice(eq + 1, amp);
          if (raw.indexOf("%") === -1 && raw.indexOf("+") === -1) v = raw;
          else { try { v = decodeURIComponent(raw.replace(/\+/g, " ")); } catch { v = raw; } }
        }
        if (first === undefined) first = v;
        else if (arr === undefined) arr = [first, v];
        else arr.push(v);
      }
    }
    pos = amp + 1;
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
      if (rawK.indexOf("%") !== -1 || rawK.indexOf("+") !== -1) {
        try { k = decodeURIComponent(rawK.replace(/\+/g, " ")); } catch {}
      }
      if (!Object.prototype.hasOwnProperty.call(out, k)) {
        let v = rawV;
        if (rawV.indexOf("%") !== -1 || rawV.indexOf("+") !== -1) {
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
      if (rawK.indexOf("%") !== -1 || rawK.indexOf("+") !== -1) {
        try { k = decodeURIComponent(rawK.replace(/\+/g, " ")); } catch {}
      }
      let v = rawV;
      if (rawV.indexOf("%") !== -1 || rawV.indexOf("+") !== -1) {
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
      if (rawK.indexOf("%") !== -1 || rawK.indexOf("+") !== -1) {
        try { k = decodeURIComponent(rawK.replace(/\+/g, " ")); } catch {}
      }
      let v = rawV;
      if (rawV.indexOf("%") !== -1 || rawV.indexOf("+") !== -1) {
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
  const len = header.length, nlen = name.length;
  let pos = 0;
  while (pos < len) {
    while (pos < len && header.charCodeAt(pos) <= 32) pos++;
    let semi = header.indexOf(";", pos);
    if (semi === -1) semi = len;
    const eq = header.indexOf("=", pos);
    if (eq !== -1 && eq < semi) {
      let ke = eq;
      while (ke > pos && header.charCodeAt(ke - 1) <= 32) ke--;
      if (ke - pos === nlen && header.startsWith(name, pos)) {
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
    pos = semi + 1;
  }
  return undefined;
}
"#);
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
            if f.req_query {
                out.push_str("    this._url = null;\n");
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
                out.push_str(r#"  _searchParams() {
    if (this._url === null) this._url = new URL(this.raw.url);
    return this._url.searchParams;
  }
  query(key) {
    const sp = this._searchParams();
    if (key === undefined) {
      const obj = {};
      for (const [k, v] of sp.entries()) {
        if (!(k in obj)) obj[k] = v;
      }
      return obj;
    }
    const v = sp.get(key);
    return v === null ? undefined : v;
  }
  queries(key) {
    const sp = this._searchParams();
    if (key === undefined) {
      const obj = {};
      for (const k of sp.keys()) obj[k] = sp.getAll(k);
      return obj;
    }
    const vals = sp.getAll(key);
    return vals.length > 0 ? vals : undefined;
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
        out.push_str("    this.env = env;\n    this.executionCtx = executionCtx;\n    this.finalized = false;\n    this._status = 200;\n    this._headers = null;\n    this._res = null;\n");
        if f.ctx_var {
            out.push_str("    this._var = null;\n");
        }
        out.push_str("  }\n");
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
      this._res = new Response(null, { status: 404 });
    }
    return this._res;
  }
  set res(val) {
"#);
        if f.ctx_header_merge {
            out.push_str(r#"    if (this._res !== null && this._res !== val && val instanceof Response) {
      val = this._mergeExistingHeaders(val);
    }
"#);
        }
        out.push_str("    this._res = val;\n    this.finalized = true;\n  }\n");

        if f.ctx_header_merge {
            out.push_str(r#"  _mergeExistingHeaders(val) {
    let hasAny = false;
    this._res.headers.forEach(() => { hasAny = true; });
    if (!hasAny) return val;
    let headers = val.headers;
    try {
      this._res.headers.forEach((v, k) => {
        if (!headers.has(k)) headers.set(k, v);
      });
      return val;
    } catch {
      const cloned = new Headers(headers);
      this._res.headers.forEach((v, k) => {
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
    const extra = typeof arg === "object" && arg !== null && "headers" in arg ? arg.headers : headers;
    const h = this._headers ? new Headers(this._headers) : new Headers();
    if (extra) {
      const eh = extra instanceof Headers ? extra : new Headers(extra);
      eh.forEach((v, k) => h.set(k, v));
    }
    const res = new Response(data, { status, headers: h });
    this._res = res;
    this.finalized = true;
    return res;
  }
"#);
        }

        if f.ctx_var {
            out.push_str(r#"  set(key, value) {
    if (this._var === null) this._var = new Map();
    this._var.set(key, value);
  }
  get(key) {
    return this._var ? this._var.get(key) : undefined;
  }
  get var() {
    return this._var ? Object.fromEntries(this._var) : {};
  }
"#);
        }

        out.push_str(r#"  _buildHeaders(contentType, extra) {
    const h = this._headers ? new Headers(this._headers) : new Headers();
    if (contentType && !h.has("content-type")) h.set("content-type", contentType);
    if (extra) {
      for (const [k, v] of Object.entries(extra)) h.set(k, v);
    }
    return h;
  }
  _finalize(res) {
"#);
        if f.ctx_header_merge {
            out.push_str("    if (this._res !== null && this._res !== res) res = this._mergeExistingHeaders(res);\n");
        }
        out.push_str("    this._res = res;\n    this.finalized = true;\n    return res;\n  }\n");

        if f.ctx_body {
            out.push_str(r#"  body(data, status, headers) {
    const st = status ?? this._status;
    const res = this._headers === null && headers === undefined
      ? new Response(data, { status: st })
      : new Response(data, { status: st, headers: this._buildHeaders(null, headers) });
    return this._finalize(res);
  }
"#);
        }
        if f.ctx_text {
            out.push_str(r#"  text(data, status, headers) {
    const st = status ?? this._status;
    const res = this._headers === null && headers === undefined
      ? (st === 200 ? new Response(data) : new Response(data, { status: st }))
      : new Response(data, { status: st, headers: this._buildHeaders("text/plain; charset=UTF-8", headers) });
    return this._finalize(res);
  }
"#);
        }
        if f.ctx_json {
            out.push_str(r#"  json(data, status, headers) {
    const st = status ?? this._status;
    const body = JSON.stringify(data);
    const res = this._headers === null && headers === undefined
      ? (st === 200 ? new Response(body, __JSON_200) : new Response(body, { status: st, headers: __JSON_200.headers }))
      : new Response(body, { status: st, headers: this._buildHeaders("application/json; charset=UTF-8", headers) });
    return this._finalize(res);
  }
"#);
        }
        if f.ctx_html {
            out.push_str(r#"  html(data, status, headers) {
    if (data && typeof data === "object" && typeof data.then === "function") {
      return data.then((resolved) => this.html(resolved, status, headers));
    }
    const body = typeof data === "string" ? data : (data == null ? "" : data.toString());
    if (body && typeof body === "object" && typeof body.then === "function") {
      return body.then((resolved) => this.html(resolved, status, headers));
    }
    const st = status ?? this._status;
    const res = this._headers === null && headers === undefined
      ? (st === 200 ? new Response(body, __HTML_200) : new Response(body, { status: st, headers: __HTML_200.headers }))
      : new Response(body, { status: st, headers: this._buildHeaders("text/html; charset=UTF-8", headers) });
    return this._finalize(res);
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
    const h = this._headers ? new Headers(this._headers) : new Headers();
    h.set("location", location);
    return this._finalize(new Response(null, { status, headers: h }));
  }
"#);
        }
        if f.ctx_not_found {
            out.push_str("  notFound() {\n    return __pyris_not_found(this);\n  }\n");
        }
        out.push_str("}\n");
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
        (err) => __pyris_on_error(err, c),
      );
    }
    const out = c.finalized ? c.res : __pyris_not_found(c);
    return isHead ? __pyris_to_head(out) : out;
  } catch (err) {
    return __pyris_on_error(err, c);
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
        (err) => __pyris_on_error(err, c),
      );
    }
    return c.finalized ? c.res : __pyris_not_found(c);
  } catch (err) {
    return __pyris_on_error(err, c);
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
  const run1 = () => {{
    if (called) throw new Error("next() called multiple times");
    called = true;
    const r1 = h1(c, () => {{
      if (!c.finalized) {{
        const nf = __pyris_not_found(c);
        if (nf && typeof nf.then === "function") return nf.then((r) => {{ if (r instanceof Response) c.res = r; }});
        if (nf instanceof Response) c.res = nf;
      }}
    }});
    if (r1 && typeof r1.then === "function") return r1.then((r) => {{ if (r instanceof Response) c.res = r; }});
    if (r1 instanceof Response) c.res = r1;
  }};
  try {{
    const r0 = h0(c, run1);
    if (r0 && typeof r0.then === "function") {{
      return r0.then(
        (r) => {{ if (r instanceof Response) c.res = r; return {finish_expr}; }},
        (err) => __pyris_on_error(err, c),
      );
    }}
    if (r0 instanceof Response) c.res = r0;
    return {finish_expr};
  }} catch (err) {{
    return __pyris_on_error(err, c);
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
    const res = fn(c, () => dispatch(i + 1));
    if (res && typeof res.then === "function") {{
      return res.then((r) => {{ if (r instanceof Response) c.res = r; }});
    }}
    if (res instanceof Response) c.res = res;
  }}
  try {{
    const p = dispatch(0);
    if (p && typeof p.then === "function") {{
      return p.then(
        () => {finish_expr},
        (err) => __pyris_on_error(err, c),
      );
    }}
    return {finish_expr};
  }} catch (err) {{
    return __pyris_on_error(err, c);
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
    for (const m of ["get", "post", "put", "delete", "patch", "options", "all"]) {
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

