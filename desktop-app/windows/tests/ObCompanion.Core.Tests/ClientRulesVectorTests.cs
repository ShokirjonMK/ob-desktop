using System.Linq;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.Local;
using ObCompanion.Core.Json;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>V27 client-rules.json va V28 config-seq.json.</summary>
    public class ClientRulesVectorTests
    {
        [Fact]
        public void Registration_and_retry_waits()
        {
            foreach (var c in Spec.Cases("client-rules.json", "registration_wait"))
            {
                var i = c.Obj("input");
                var (wait, hold) = ClientRules.RegistrationWait((int)i.Long("status"), i.Long("retry_after_s"), i.Long("backoff_ms"), Number(i, "u"), 300_000);
                Assert.True(c.Obj("expect").Long("wait_ms") == wait && c.Obj("expect").BoolOr("hold", false) == hold, c.Str("name") + ": " + wait);
            }
            foreach (var c in Spec.Cases("client-rules.json", "registration_paused"))
                Assert.Equal(c.Long("expect_ms"), ClientRules.RegistrationPausedWait(c.Long("retry_after_s")));
            foreach (var c in Spec.Cases("client-rules.json", "retry_after_wait"))
                Assert.Equal(c.Long("expect_ms"), ClientRules.RetryAfterWait(c.Long("backoff_ms"), c.Long("retry_after_s"), Number(c, "u")));
            foreach (var c in Spec.Cases("client-rules.json", "config_refresh"))
                Assert.Equal(c.BoolOr("refresh", false), ClientRules.ConfigNeedsRefresh(c.Long("now"), c.Long("expires_at"), 10_800_000));
            foreach (var c in Spec.Cases("client-rules.json", "intent_retry"))
            {
                var i = c.Obj("input");
                var d = ClientRules.IntentRetryDelayMs((int)i.Long("status"), (int)i.Long("retries_done"), i.Long("now"), i.Long("offer_expires"), i.BoolOr("cancelled", false));
                var e = c.Obj("expect");
                Assert.True(e.BoolOr("retry", false) == (d != null) && (d == null || e.Long("delay_ms") == d), c.Str("name"));
            }
        }

        [Fact]
        public void Windows_local_caller_decision()
        {
            foreach (var c in Spec.Vectors("client-rules.json").Obj("caller_windows").ArrOrNull("cases")!.Select(x => x.AsObject()))
            {
                LocalCaller? caller = null;
                var o = c.ObjOrNull("caller");
                if (o != null)
                    caller = new LocalCaller
                    {
                        Pid = (int)o.Long("pid"), ImagePath = o.StrOrNull("image_path"), SessionId = (int)o.Long("session_id"),
                        SignatureValid = o.BoolOr("signature_valid", false), SignerOrg = o.StrOrNull("signer_org"), DebugPort = o.BoolOr("debug_port", false),
                    };
                var (ok, reason) = CallerPolicy.Decide(caller);
                var e = c.Obj("expect");
                Assert.True(e.BoolOr("ok", false) == ok && e.Str("reason") == reason, c.Str("name") + ": " + reason);
            }
        }

        [Fact]
        public void Config_seq_rule()
        {
            var v = Spec.Vectors("config-seq.json");
            foreach (var c in Spec.Cases("config-seq.json"))
            {
                var store = new ConfigStore(new ServerDocVerifier(ServerDocTests.Boot()));
                Assert.Null(store.Accept(v.Obj("held"), v.Long("now"), null));
                var err = store.Accept(c.Obj("frame"), v.Long("now"), null);
                Assert.True(c.Str("expect") == (err ?? "accept"), c.Str("name") + ": " + (err ?? "accept"));
                if (err == null) Assert.Equal(c.Long("expires_at_after"), store.ExpiresAt);
            }
        }

        private static double Number(JsonObject o, string k) => o.Get(k)!.AsDouble();
    }
}
