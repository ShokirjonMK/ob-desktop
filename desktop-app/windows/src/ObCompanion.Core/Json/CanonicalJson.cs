using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Json
{
    /// <summary>
    /// OB-CJ1 kanonik JSON (spec/CRYPTO.md; test vektorlari spec/test-vectors/canonical.json):
    /// kalitlar baytma-bayt tartibda, bo'sh joysiz; faqat butun sonlar |n| &lt;= 2^53-1 (kasr, daraja, -0 yo'q);
    /// bo'sh obyekt yo'q; kalit ^[a-z][a-z0-9_]*$; satrda C0, DEL, U+2028/2029 yo'q (C1 ruxsat: CRYPTO.md §2.1-5 va gen_vectors.mjs); chuqurlik &lt;= 16;
    /// satrlar xom UTF-8, faqat " va \ escape qilinadi.
    /// </summary>
    public static class CanonicalJson
    {
        public const int MaxDepth = 16;
        public const long MaxSafeInt = 9007199254740991L;

        /// <summary>Kanonik JSON xatosi; <see cref="Code"/>: float | neg_zero | int_range | empty_object | dup_key | bad_key | bad_char | bad_unicode | too_deep | syntax.</summary>
        public sealed class CanonicalException : Exception
        {
            public string Code { get; }
            public CanonicalException(string code) : base("OB-CJ1: " + code) { Code = code; }
            public CanonicalException() : this("syntax") { }
            public CanonicalException(string message, Exception inner) : base(message, inner) { Code = "syntax"; }
        }

        /// <summary>Matnni qat'iy tahlil qilib kanonik ko'rinishga o'tkazadi.</summary>
        public static string FromText(string json)
        {
            JsonValue v;
            try { v = JsonParser.Parse(json, 64); }
            catch (JsonException e) { throw new CanonicalException(e.Code == "too_large" ? "syntax" : e.Code); }
            return Encode(v);
        }

        /// <summary>Qiymatni tekshiradi va kanonik matnga kodlaydi.</summary>
        public static string Encode(JsonValue v)
        {
            var sb = new StringBuilder();
            Write(sb, v, 1);
            return sb.ToString();
        }

        public static byte[] EncodeUtf8(JsonValue v) => Codec.Utf8(Encode(v));

        /// <summary>
        /// Imzolanadigan xabar: M(label, doc) = UTF8(label) || 0x00 || UTF8(canonical(doc \ {"sig"})).
        /// </summary>
        public static byte[] Message(string label, JsonObject doc)
        {
            var copy = new JsonObject();
            foreach (var kv in doc.Items) if (kv.Key != "sig") copy.Set(kv.Key, kv.Value);
            var l = Codec.Utf8(label);
            var c = EncodeUtf8(JsonValue.Obj(copy));
            var m = new byte[l.Length + 1 + c.Length];
            Buffer.BlockCopy(l, 0, m, 0, l.Length);
            Buffer.BlockCopy(c, 0, m, l.Length + 1, c.Length);
            return m;
        }

        private static void Write(StringBuilder sb, JsonValue v, int depth)
        {
            switch (v.Kind)
            {
                case JsonKind.Null: sb.Append("null"); return;
                case JsonKind.Bool: sb.Append(v.AsBool() ? "true" : "false"); return;
                case JsonKind.Number: sb.Append(Number(v.RawNumber)); return;
                case JsonKind.String: Str(sb, v.AsString()); return;
                case JsonKind.Array:
                    if (depth > MaxDepth) throw new CanonicalException("too_deep");
                    sb.Append('[');
                    var a = v.AsArray();
                    for (int i = 0; i < a.Count; i++)
                    {
                        if (i > 0) sb.Append(',');
                        Write(sb, a[i], depth + 1);
                    }
                    sb.Append(']');
                    return;
                case JsonKind.Object:
                    if (depth > MaxDepth) throw new CanonicalException("too_deep");
                    var o = v.AsObject();
                    if (o.Count == 0) throw new CanonicalException("empty_object");
                    var items = new List<KeyValuePair<string, JsonValue>>(o.Items);
                    foreach (var kv in items) if (!ValidKey(kv.Key)) throw new CanonicalException("bad_key");
                    items.Sort((x, y) => string.CompareOrdinal(x.Key, y.Key)); // kalitlar ASCII: ordinal = baytma-bayt
                    sb.Append('{');
                    for (int i = 0; i < items.Count; i++)
                    {
                        if (i > 0) sb.Append(',');
                        sb.Append('"').Append(items[i].Key).Append("\":");
                        Write(sb, items[i].Value, depth + 1);
                    }
                    sb.Append('}');
                    return;
            }
        }

        public static bool ValidKey(string k)
        {
            if (k.Length == 0 || k.Length > 64 || k[0] < 'a' || k[0] > 'z') return false;
            foreach (char c in k)
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
            return true;
        }

        private static string Number(string raw)
        {
            if (raw.IndexOf('.') >= 0 || raw.IndexOf('e') >= 0 || raw.IndexOf('E') >= 0) throw new CanonicalException("float");
            if (raw == "-0") throw new CanonicalException("neg_zero");
            string digits = raw[0] == '-' ? raw.Substring(1) : raw;
            if (digits.Length > 16) throw new CanonicalException("int_range");
            long n = long.Parse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
            if (n > MaxSafeInt || n < -MaxSafeInt) throw new CanonicalException("int_range");
            return n.ToString(CultureInfo.InvariantCulture);
        }

        /// <summary>Satr belgilari: C0 (U+0000..001F), DEL, U+2028/2029 taqiqlangan; yolg'iz surrogat taqiqlangan.</summary>
        public static string? CheckText(string s)
        {
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c < 0x20 || c == 0x7F || c == (char)0x2028 || c == (char)0x2029) return "bad_char";
                if (char.IsHighSurrogate(c))
                {
                    if (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1])) return "bad_unicode";
                    i++;
                }
                else if (char.IsLowSurrogate(c)) return "bad_unicode";
            }
            return null;
        }

        private static void Str(StringBuilder sb, string s)
        {
            var err = CheckText(s);
            if (err != null) throw new CanonicalException(err);
            sb.Append('"');
            foreach (char c in s)
            {
                if (c == '"') sb.Append("\\\"");
                else if (c == '\\') sb.Append("\\\\");
                else sb.Append(c);
            }
            sb.Append('"');
        }
    }
}
