using System;
using System.Collections.Generic;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Tpm;
using Xunit;

namespace ObCompanion.Core.Tests
{
    /// <summary>
    /// 2026-12-12: the production attestor (RawAttestorAdapter) was not an ITcgLogSource, so the engine never sent the TCG measured-boot log at
    /// register/finish (demo: real Intel/AMD computers on 1.0.30 = register.tcg_missing). The tests used SoftTpm, which IS a log source, so they passed.
    /// These tests pin the adapter itself.
    /// </summary>
    public class TcgLogSourceTests
    {
        private sealed class NoKeys : IRawKeyStore
        {
            public RawTpmKey? Load(string name) => null;
            public void Save(string name, RawTpmKey key) { }
            public void Delete(string name) { }
        }

        private static RawAttestorAdapter Adapter(Func<byte[]?>? log) =>
            new RawAttestorAdapter(() => throw new InvalidOperationException("TPM is not opened for the log"), () => throw new InvalidOperationException("no probe"), new NoKeys(), log);

        [Fact]
        public void Production_adapter_is_a_tcg_log_source() => Assert.True(typeof(ITcgLogSource).IsAssignableFrom(typeof(RawAttestorAdapter)));

        [Fact]
        public void Adapter_forwards_the_log_without_opening_the_tpm()
        {
            var bytes = new byte[] { 1, 2, 3, 4 };
            IAttestor a = Adapter(() => bytes);
            Assert.Same(bytes, (a as ITcgLogSource)?.GetTcgLog());
        }

        [Fact]
        public void No_source_or_failing_source_gives_no_log()
        {
            Assert.Null(Adapter(null).GetTcgLog());
            Assert.Null(Adapter(() => null).GetTcgLog());
            Assert.Null(Adapter(() => throw new UnauthorizedAccessException()).GetTcgLog());
        }
    }
}
