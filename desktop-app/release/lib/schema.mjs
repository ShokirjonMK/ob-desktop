// The JSON Schema 2020-12 subset used by release-manifest.v1.schema.json (the same subset spec/tools/check_vectors.py
// implements): $ref (local #/...), type, const, enum, pattern, min/maxLength, minimum/maximum, required, properties,
// patternProperties, additionalProperties:false, min/maxItems, items, oneOf.
const isType = (v, t) => {
  switch (t) {
    case 'object': return v !== null && typeof v === 'object' && !Array.isArray(v);
    case 'array': return Array.isArray(v);
    case 'string': return typeof v === 'string';
    case 'integer': return Number.isInteger(v);
    case 'number': return typeof v === 'number';
    case 'boolean': return typeof v === 'boolean';
    case 'null': return v === null;
    default: return false;
  }
};
const deepEq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

export function validate(v, s, root, path = '$') {
  let errs = [];
  if (s.$ref) {
    let node = root;
    for (const p of s.$ref.replace(/^#\/?/, '').split('/').filter(Boolean)) node = node[p];
    errs = errs.concat(validate(v, node, root, path));
  }
  if (s.type !== undefined) {
    const ts = Array.isArray(s.type) ? s.type : [s.type];
    if (!ts.some((t) => isType(v, t))) return errs.concat(`${path}: type ${v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v} not in ${ts.join('|')}`);
  }
  if ('const' in s && !deepEq(v, s.const)) errs.push(`${path}: const ${JSON.stringify(s.const)}`);
  if (s.enum && !s.enum.some((e) => deepEq(e, v))) errs.push(`${path}: enum ${JSON.stringify(v)}`);
  if (typeof v === 'string') {
    if (s.pattern && !new RegExp(s.pattern, 'u').test(v)) errs.push(`${path}: pattern ${s.pattern}`);
    const n = [...v].length;
    if (n > (s.maxLength ?? Infinity) || n < (s.minLength ?? 0)) errs.push(`${path}: length`);
  }
  if (Number.isInteger(v)) {
    if (v < (s.minimum ?? -Infinity) || v > (s.maximum ?? Infinity)) errs.push(`${path}: range ${v}`);
  }
  if (isType(v, 'object')) {
    for (const r of s.required || []) if (!(r in v)) errs.push(`${path}: missing ${r}`);
    const props = s.properties || {}, pats = s.patternProperties || {};
    for (const [k, x] of Object.entries(v)) {
      if (k in props) { errs = errs.concat(validate(x, props[k], root, `${path}.${k}`)); continue; }
      const m = Object.entries(pats).filter(([pp]) => new RegExp(pp, 'u').test(k));
      for (const [, ps] of m) errs = errs.concat(validate(x, ps, root, `${path}.${k}`));
      if (!m.length && s.additionalProperties === false) errs.push(`${path}: unknown ${k}`);
    }
  }
  if (Array.isArray(v)) {
    if (v.length < (s.minItems ?? 0) || v.length > (s.maxItems ?? Infinity)) errs.push(`${path}: items count ${v.length}`);
    if (s.items) v.forEach((x, i) => { errs = errs.concat(validate(x, s.items, root, `${path}[${i}]`)); });
  }
  if (s.oneOf) {
    const ok = s.oneOf.filter((sub) => validate(v, sub, root, path).length === 0).length;
    if (ok !== 1) errs.push(`${path}: oneOf matched ${ok}`);
  }
  return errs;
}
