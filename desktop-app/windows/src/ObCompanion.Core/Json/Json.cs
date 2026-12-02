using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace ObCompanion.Core.Json
{
    /// <summary>JSON qiymat turi.</summary>
    public enum JsonKind { Null, Bool, Number, String, Array, Object }

    /// <summary>
    /// Kichik, qat'iy JSON modeli (tashqi kutubxonasiz: exe hajmini kichik saqlash uchun).
    /// Raqamlar asl matn ko'rinishida saqlanadi (kanonik JSON va imzo uchun yo'qotishsiz).
    /// </summary>
    public sealed class JsonValue
    {
        private readonly object? _v;

        public JsonKind Kind { get; }

        private JsonValue(JsonKind kind, object? v) { Kind = kind; _v = v; }

        public static readonly JsonValue Null = new JsonValue(JsonKind.Null, null);
        public static readonly JsonValue True = new JsonValue(JsonKind.Bool, true);
        public static readonly JsonValue False = new JsonValue(JsonKind.Bool, false);

        public static JsonValue Bool(bool b) => b ? True : False;
        public static JsonValue Str(string s) => new JsonValue(JsonKind.String, s ?? throw new ArgumentNullException(nameof(s)));
        public static JsonValue Num(long n) => new JsonValue(JsonKind.Number, n.ToString(CultureInfo.InvariantCulture));
        /// <summary>Raqam, asl matn bilan (parser chaqiradi; matn JSON grammatikasiga mos bo'lishi shart).</summary>
        internal static JsonValue NumRaw(string raw) => new JsonValue(JsonKind.Number, raw);
        public static JsonValue Arr(List<JsonValue> items) => new JsonValue(JsonKind.Array, items);
        public static JsonValue Arr(params JsonValue[] items) => new JsonValue(JsonKind.Array, new List<JsonValue>(items));
        public static JsonValue Obj(JsonObject o) => new JsonValue(JsonKind.Object, o);
        public static JsonValue Obj() => new JsonValue(JsonKind.Object, new JsonObject());

        public bool IsNull => Kind == JsonKind.Null;

        public bool AsBool() => Kind == JsonKind.Bool ? (bool)_v! : throw new JsonException("bool kutilgan");
        public string AsString() => Kind == JsonKind.String ? (string)_v! : throw new JsonException("string kutilgan");
        public string RawNumber => Kind == JsonKind.Number ? (string)_v! : throw new JsonException("raqam kutilgan");

        public long AsLong()
        {
            if (Kind != JsonKind.Number) throw new JsonException("raqam kutilgan");
            if (!long.TryParse((string)_v!, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long n))
                throw new JsonException("butun son kutilgan");
            return n;
        }

        public double AsDouble()
        {
            if (Kind != JsonKind.Number) throw new JsonException("raqam kutilgan");
            return double.Parse((string)_v!, NumberStyles.Float, CultureInfo.InvariantCulture);
        }

        public List<JsonValue> AsArray() => Kind == JsonKind.Array ? (List<JsonValue>)_v! : throw new JsonException("massiv kutilgan");
        public JsonObject AsObject() => Kind == JsonKind.Object ? (JsonObject)_v! : throw new JsonException("obyekt kutilgan");

        public override string ToString() => JsonWriter.Write(this);
    }

    /// <summary>Kiritish tartibini saqlovchi JSON obyekt (takroriy kalit taqiqlangan).</summary>
    public sealed class JsonObject
    {
        private readonly List<KeyValuePair<string, JsonValue>> _items = new List<KeyValuePair<string, JsonValue>>();
        private readonly Dictionary<string, int> _index = new Dictionary<string, int>(StringComparer.Ordinal);

        public int Count => _items.Count;
        public IReadOnlyList<KeyValuePair<string, JsonValue>> Items => _items;

        public JsonObject Set(string key, JsonValue value)
        {
            if (_index.TryGetValue(key, out int i)) _items[i] = new KeyValuePair<string, JsonValue>(key, value);
            else { _index[key] = _items.Count; _items.Add(new KeyValuePair<string, JsonValue>(key, value)); }
            return this;
        }

        public JsonObject Set(string key, string value) => Set(key, JsonValue.Str(value));
        public JsonObject Set(string key, long value) => Set(key, JsonValue.Num(value));
        public JsonObject Set(string key, bool value) => Set(key, JsonValue.Bool(value));

        internal bool AddUnique(string key, JsonValue value)
        {
            if (_index.ContainsKey(key)) return false;
            Set(key, value);
            return true;
        }

        public bool Has(string key) => _index.ContainsKey(key);

        public JsonValue? Get(string key) => _index.TryGetValue(key, out int i) ? _items[i].Value : null;

        public string Str(string key) => (Get(key) ?? throw new JsonException("maydon yo'q: " + key)).AsString();
        public string? StrOrNull(string key) { var v = Get(key); return v == null || v.IsNull ? null : v.AsString(); }
        public long Long(string key) => (Get(key) ?? throw new JsonException("maydon yo'q: " + key)).AsLong();
        public long LongOr(string key, long def) { var v = Get(key); return v == null || v.IsNull ? def : v.AsLong(); }
        public bool BoolOr(string key, bool def) { var v = Get(key); return v == null || v.IsNull ? def : v.AsBool(); }
        public JsonObject Obj(string key) => (Get(key) ?? throw new JsonException("maydon yo'q: " + key)).AsObject();
        public JsonObject? ObjOrNull(string key) { var v = Get(key); return v == null || v.IsNull ? null : v.AsObject(); }
        public List<JsonValue>? ArrOrNull(string key) { var v = Get(key); return v == null || v.IsNull ? null : v.AsArray(); }

        public List<string> StrList(string key)
        {
            var r = new List<string>();
            var a = ArrOrNull(key);
            if (a != null) foreach (var x in a) r.Add(x.AsString());
            return r;
        }
    }

    public sealed class JsonException : Exception
    {
        /// <summary>Mashina o'qiydigan sabab: syntax | dup_key | bad_unicode | too_deep | too_large | type.</summary>
        public string Code { get; } = "syntax";
        public JsonException(string message) : base(message) { }
        public JsonException(string code, string message) : base(message) { Code = code; }
        public JsonException() { }
        public JsonException(string message, Exception inner) : base(message, inner) { }
    }

    /// <summary>Qat'iy parser: RFC 8259, takroriy kalit rad, chuqurlik va hajm chegarasi, ortiqcha matn rad.</summary>
    public static class JsonParser
    {
        public const int DefaultMaxDepth = 32;
        public const int DefaultMaxLength = 1 << 20;

        public static JsonValue Parse(string text, int maxDepth = DefaultMaxDepth, int maxLength = DefaultMaxLength)
        {
            if (text == null) throw new ArgumentNullException(nameof(text));
            if (text.Length > maxLength) throw new JsonException("too_large", "JSON juda katta");
            var p = new P(text, maxDepth);
            p.Ws();
            var v = p.Value(0);
            p.Ws();
            if (p.Pos != text.Length) throw new JsonException("JSON oxirida ortiqcha belgi");
            return v;
        }

        public static JsonObject ParseObject(string text, int maxDepth = DefaultMaxDepth, int maxLength = DefaultMaxLength)
            => Parse(text, maxDepth, maxLength).AsObject();

        private sealed class P
        {
            private readonly string _s;
            private readonly int _maxDepth;
            public int Pos;

            public P(string s, int maxDepth) { _s = s; _maxDepth = maxDepth; }

            public void Ws()
            {
                while (Pos < _s.Length)
                {
                    char c = _s[Pos];
                    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') Pos++;
                    else break;
                }
            }

            private JsonException Err(string m, string code = "syntax") => new JsonException(code, m + " (pozitsiya " + Pos.ToString(CultureInfo.InvariantCulture) + ")");

            public JsonValue Value(int depth)
            {
                if (depth > _maxDepth) throw Err("JSON juda chuqur", "too_deep");
                if (Pos >= _s.Length) throw Err("JSON kutilmaganda tugadi");
                char c = _s[Pos];
                switch (c)
                {
                    case '{': return Object(depth);
                    case '[': return Array(depth);
                    case '"': return JsonValue.Str(String());
                    case 't': Lit("true"); return JsonValue.True;
                    case 'f': Lit("false"); return JsonValue.False;
                    case 'n': Lit("null"); return JsonValue.Null;
                    default:
                        if (c == '-' || (c >= '0' && c <= '9')) return Number();
                        throw Err("noto'g'ri JSON belgisi");
                }
            }

            private void Lit(string w)
            {
                if (string.CompareOrdinal(_s, Pos, w, 0, w.Length) != 0) throw Err("noto'g'ri literal");
                Pos += w.Length;
            }

            private JsonValue Object(int depth)
            {
                Pos++;
                var o = new JsonObject();
                Ws();
                if (Pos < _s.Length && _s[Pos] == '}') { Pos++; return JsonValue.Obj(o); }
                while (true)
                {
                    Ws();
                    if (Pos >= _s.Length || _s[Pos] != '"') throw Err("kalit kutilgan");
                    string k = String();
                    Ws();
                    if (Pos >= _s.Length || _s[Pos] != ':') throw Err("':' kutilgan");
                    Pos++;
                    Ws();
                    var v = Value(depth + 1);
                    if (!o.AddUnique(k, v)) throw Err("takroriy kalit: " + k, "dup_key");
                    Ws();
                    if (Pos >= _s.Length) throw Err("obyekt tugamagan");
                    if (_s[Pos] == ',') { Pos++; continue; }
                    if (_s[Pos] == '}') { Pos++; return JsonValue.Obj(o); }
                    throw Err("',' yoki '}' kutilgan");
                }
            }

            private JsonValue Array(int depth)
            {
                Pos++;
                var a = new List<JsonValue>();
                Ws();
                if (Pos < _s.Length && _s[Pos] == ']') { Pos++; return JsonValue.Arr(a); }
                while (true)
                {
                    Ws();
                    a.Add(Value(depth + 1));
                    Ws();
                    if (Pos >= _s.Length) throw Err("massiv tugamagan");
                    if (_s[Pos] == ',') { Pos++; continue; }
                    if (_s[Pos] == ']') { Pos++; return JsonValue.Arr(a); }
                    throw Err("',' yoki ']' kutilgan");
                }
            }

            private string String()
            {
                Pos++;
                var sb = new StringBuilder();
                while (true)
                {
                    if (Pos >= _s.Length) throw Err("satr tugamagan");
                    char c = _s[Pos++];
                    if (c == '"') break;
                    if (c < 0x20) throw Err("satrda boshqaruv belgisi");
                    if (c != '\\') { sb.Append(c); continue; }
                    if (Pos >= _s.Length) throw Err("satr tugamagan");
                    char e = _s[Pos++];
                    switch (e)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (Pos + 4 > _s.Length) throw Err("\\u qisqa");
                            int code = 0;
                            for (int i = 0; i < 4; i++)
                            {
                                int h = Hex(_s[Pos + i]);
                                if (h < 0) throw Err("\\u noto'g'ri");
                                code = (code << 4) | h;
                            }
                            Pos += 4;
                            sb.Append((char)code);
                            break;
                        default: throw Err("noto'g'ri escape");
                    }
                }
                string r = sb.ToString();
                ValidateSurrogates(r);
                return r;
            }

            private void ValidateSurrogates(string r)
            {
                for (int i = 0; i < r.Length; i++)
                {
                    char c = r[i];
                    if (char.IsHighSurrogate(c))
                    {
                        if (i + 1 >= r.Length || !char.IsLowSurrogate(r[i + 1])) throw Err("yolg'iz surrogat", "bad_unicode");
                        i++;
                    }
                    else if (char.IsLowSurrogate(c)) throw Err("yolg'iz surrogat", "bad_unicode");
                }
            }

            private static int Hex(char c)
            {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            }

            private JsonValue Number()
            {
                int start = Pos;
                if (_s[Pos] == '-') Pos++;
                if (Pos >= _s.Length) throw Err("raqam tugamagan");
                if (_s[Pos] == '0') Pos++;
                else if (_s[Pos] >= '1' && _s[Pos] <= '9') { while (Pos < _s.Length && char.IsDigit(_s[Pos]) && _s[Pos] < 128) Pos++; }
                else throw Err("raqam noto'g'ri");
                if (Pos < _s.Length && _s[Pos] == '.')
                {
                    Pos++;
                    int d = Pos;
                    while (Pos < _s.Length && _s[Pos] >= '0' && _s[Pos] <= '9') Pos++;
                    if (Pos == d) throw Err("kasr qismi yo'q");
                }
                if (Pos < _s.Length && (_s[Pos] == 'e' || _s[Pos] == 'E'))
                {
                    Pos++;
                    if (Pos < _s.Length && (_s[Pos] == '+' || _s[Pos] == '-')) Pos++;
                    int d = Pos;
                    while (Pos < _s.Length && _s[Pos] >= '0' && _s[Pos] <= '9') Pos++;
                    if (Pos == d) throw Err("daraja qismi yo'q");
                }
                return JsonValue.NumRaw(_s.Substring(start, Pos - start));
            }
        }
    }

    /// <summary>Ixcham JSON yozuvchi (bo'sh joysiz, kiritish tartibida).</summary>
    public static class JsonWriter
    {
        public static string Write(JsonValue v)
        {
            var sb = new StringBuilder();
            Write(sb, v, sortKeys: false);
            return sb.ToString();
        }

        public static string Write(JsonObject o) => Write(JsonValue.Obj(o));

        internal static void Write(StringBuilder sb, JsonValue v, bool sortKeys)
        {
            switch (v.Kind)
            {
                case JsonKind.Null: sb.Append("null"); break;
                case JsonKind.Bool: sb.Append(v.AsBool() ? "true" : "false"); break;
                case JsonKind.Number: sb.Append(v.RawNumber); break;
                case JsonKind.String: WriteString(sb, v.AsString()); break;
                case JsonKind.Array:
                    sb.Append('[');
                    var a = v.AsArray();
                    for (int i = 0; i < a.Count; i++)
                    {
                        if (i > 0) sb.Append(',');
                        Write(sb, a[i], sortKeys);
                    }
                    sb.Append(']');
                    break;
                case JsonKind.Object:
                    sb.Append('{');
                    var items = new List<KeyValuePair<string, JsonValue>>(v.AsObject().Items);
                    if (sortKeys) items.Sort((x, y) => string.CompareOrdinal(x.Key, y.Key));
                    for (int i = 0; i < items.Count; i++)
                    {
                        if (i > 0) sb.Append(',');
                        WriteString(sb, items[i].Key);
                        sb.Append(':');
                        Write(sb, items[i].Value, sortKeys);
                    }
                    sb.Append('}');
                    break;
            }
        }

        /// <summary>RFC 8785 uslubidagi minimal escape: faqat ", \ va U+0000..U+001F; qolgani UTF-8 sifatida.</summary>
        internal static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }
    }
}
