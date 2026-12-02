using System.Collections.Generic;
using System.Linq;
using ObCompanion.Core.Inventory;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;
using Xunit;

namespace ObCompanion.Core.Tests
{
    public class InventoryVectorTests
    {
        [Fact]
        public void Normalization_text_and_hash_cases()
        {
            var v = Spec.Vectors("normalization.json");
            foreach (var c in v.ArrOrNull("text_cases")!.Select(x => x.AsObject()))
            {
                Assert.Equal(c.StrOrNull("display"), Wire.Display(c.StrOrNull("raw")));
                Assert.Equal(c.StrOrNull("text"), Wire.NText(c.StrOrNull("raw")));
            }
            foreach (var c in v.ArrOrNull("hash_cases")!.Select(x => x.AsObject()))
                Assert.True(c.StrOrNull("hash") == Wire.FieldHash(c.Str("path"), c.Str("type"), c.StrOrNull("raw")), c.Str("type") + " " + c.StrOrNull("raw"));
            Assert.Equal(v.StrList("invalid_values"), Wire.Invalid.ToList());
            Assert.Equal(v.StrList("bogus_uuids"), Wire.BogusUuids.ToList());
        }

        [Fact]
        public void Fingerprint_cases_raw_to_wire_to_fp()
        {
            int n = 0;
            foreach (var c in Spec.Cases("fingerprint.json"))
            {
                string name = c.Str("name");
                var wire = Wire.ToWire(c.Obj("raw"));
                Assert.True(CanonicalJson.Encode(c.Get("wire")!) == CanonicalJson.Encode(JsonValue.Obj(wire)), name + " wire");
                Assert.Equal(c.Str("wire_canonical_sha256"), Codec.Sha256Hex(CanonicalJson.EncodeUtf8(JsonValue.Obj(wire))));
                var fp = Fingerprint.Compute(wire);
                var proj = c.Obj("projections");
                foreach (var k in Fingerprint.Names)
                {
                    var want = proj.Get(k)!;
                    var got = fp.Projections[k];
                    Assert.True((want.IsNull ? "null" : CanonicalJson.Encode(want)) == (got == null ? "null" : CanonicalJson.Encode(got)), name + " proj " + k);
                    Assert.True(c.Obj("components").StrOrNull(k) == fp.Components[k], name + " comp " + k);
                }
                Assert.Equal(c.Str("fp_all"), fp.FpAll);
                Assert.Equal(c.Str("fp_hard"), fp.FpHard);
                n++;
            }
            Assert.True(n >= 7);
        }

        [Fact]
        public void Drift_cases()
        {
            foreach (var c in Spec.Cases("drift.json"))
            {
                Dictionary<string, string?> D(JsonObject o) => o.Items.ToDictionary(kv => kv.Key, kv => kv.Value.IsNull ? null : kv.Value.AsString());
                var p = c.Obj("policy");
                var r = Fingerprint.ClassifyDrift(D(c.Obj("old_components")), D(c.Obj("new_components")),
                    p.Has("hard") ? p.StrList("hard") : null, p.Has("soft") ? p.StrList("soft") : null,
                    p.StrOrNull("hard_missing") ?? "hard", p.StrOrNull("hard_action") ?? "quarantine", p.LongOr("soft_burst", 3), p.LongOr("prior_soft_24h", 0));
                var e = c.Obj("expect");
                string name = c.Str("name");
                Assert.True(e.StrList("hard").SequenceEqual(r.hard), name);
                Assert.True(e.StrList("soft").SequenceEqual(r.soft), name);
                Assert.True(e.StrList("signal").SequenceEqual(r.signal), name);
                Assert.True(e.Str("verdict") == r.verdict, name);
                Assert.True(e.StrOrNull("reason") == r.reason, name);
            }
        }

        [Fact]
        public void Lan_prefix()
        {
            Assert.Equal("192.168.1.0/24", Fingerprint.LanPrefix("192.168.1.23"));
            Assert.Equal("fd12:3456:789a:1::/64", Fingerprint.LanPrefix("fd12:3456:789a:1:a1b2:c3d4:e5f6:1"));
            Assert.Equal("fe80:0:0:0::/64", Fingerprint.LanPrefix("fe80::1"));
            Assert.Null(Fingerprint.LanPrefix("1::2::3"));
        }
    }
}
