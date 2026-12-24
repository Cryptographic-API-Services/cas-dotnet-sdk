using System.Text;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.Sponges;
using CasDotnetSdkTests.Nist;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// SHAKE, cSHAKE and Ascon-XOF128/CXOF128 against NIST ACVP; TurboSHAKE and KangarooTwelve
    /// against RFC 9861, which has no NIST program.
    /// </summary>
    public class XofWrapperTests
    {
        private static readonly XofWrapper Xof = new XofWrapper();

        [Theory]
        [InlineData(128, 269)]
        [InlineData(256, 237)]
        public void ShakeMatchesNist(int bits, int vectors)
        {
            VectorSuite.Acvp($"SHAKE-{bits}-FIPS202", $"SHAKE-{bits}", null, vectors, 0,
                c => Check(c, (m, n) => bits == 128 ? Xof.Shake128(m, n) : Xof.Shake256(m, n), leftAligned: true));
        }

        // Skips messages that aren't whole bytes and the Monte Carlo case.
        [Theory]
        [InlineData(128, 13, 88)]
        [InlineData(256, 15, 86)]
        public void CShakeMatchesNist(int bits, int run, int skipped)
        {
            VectorSuite.Acvp($"cSHAKE-{bits}-1.0", $"cSHAKE-{bits}", null, run, skipped, c =>
            {
                if (c.String("testType") != "AFT")
                {
                    return VectorSuite.Skip;
                }
                byte[] customization = Encoding.ASCII.GetBytes(c.String("customization"));
                byte[] functionName = Encoding.ASCII.GetBytes(c.String("functionName"));
                return Check(c, (m, n) => bits == 128 ? Xof.CShake128(m, n, customization, functionName) : Xof.CShake256(m, n, customization, functionName), leftAligned: true);
            });
        }

        [Fact]
        public void AsconXof128MatchesNist()
        {
            VectorSuite.Acvp("Ascon-XOF128-SP800-232", "Ascon", "XOF128", 13, 47, c => Check(c, Xof.AsconXof128));
        }

        [Fact]
        public void AsconCxof128MatchesNist()
        {
            VectorSuite.Acvp("Ascon-CXOF128-SP800-232", "Ascon", "CXOF128", 2, 58, c =>
                c.Int("csLen") % 8 != 0 ? VectorSuite.Skip : Check(c, (m, n) => Xof.AsconCxof128(m, n, c.Hex("cs"))));
        }

        // RFC 9861 section 5, with an empty message (and customization string).
        [Fact]
        public void TurboShakeAndKangarooTwelveMatchRfc9861()
        {
            byte[] empty = Array.Empty<byte>();
            Assert.Equal("1E415F1C5983AFF2169217277D17BB538CD945A397DDEC541F1CE41AF2C1B74C", Convert.ToHexString(Xof.TurboShake128(empty, 32)));
            Assert.Equal("367A329DAFEA871C7802EC67F905AE13C57695DC2C6663C61035F59A18F8E7DB11EDC0E12E91EA60EB6B32DF06DD7F002FBAFABB6E13EC1CC20D995547600DB0", Convert.ToHexString(Xof.TurboShake256(empty, 64)));
            Assert.Equal("1AC2D450FC3B4205D19DA7BFCA1B37513C0803577AC7167F06FE2CE1F0EF39E5", Convert.ToHexString(Xof.Kt128(empty, 32)));
            Assert.Equal("B23D2E9CEA9F4904E02BEC06817FC10CE38CE8E93EF4C89E6537076AF8646404E3E8B68107B8833A5D30490AA33482353FD4ADC7148ECB782855003AAEBDE4A9", Convert.ToHexString(Xof.Kt256(empty, 64)));
        }

        [Fact]
        public void CustomizationSeparatesOutputs()
        {
            byte[] data = { 1, 2, 3 };
            byte[] name = Encoding.UTF8.GetBytes("purpose A");
            Assert.Equal(Xof.Shake128(data, 32), Xof.CShake128(data, 32));
            Assert.Equal(Xof.Shake256(data, 32), Xof.CShake256(data, 32));
            foreach (Func<byte[], int, byte[]?, byte[]> hash in new Func<byte[], int, byte[]?, byte[]>[]
            {
                (d, n, c) => Xof.CShake128(d, n, c), (d, n, c) => Xof.CShake256(d, n, c), Xof.Kt128, Xof.Kt256, Xof.AsconCxof128,
            })
            {
                Assert.Equal(hash(data, 32, null), hash(data, 32, Array.Empty<byte>()));
                Assert.NotEqual(hash(data, 32, null), hash(data, 32, name));
                Assert.Equal(hash(data, 16, name), hash(data, 32, name).Take(16));
            }
            // The function name and the customization string are different inputs.
            Assert.NotEqual(Xof.CShake128(data, 32, name), Xof.CShake128(data, 32, null, name));
        }

        [Fact]
        public void ChecksItsArguments()
        {
            byte[] data = { 1 };
            Assert.Throws<ArgumentNullException>(() => Xof.Shake128(null!, 32));
            Assert.Throws<ArgumentOutOfRangeException>(() => Xof.Shake128(data, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Xof.CShake256(data, -1));
            Assert.Throws<ArgumentOutOfRangeException>(() => Xof.Kt128(data, XofWrapper.MaxOutputLength + 1));
            Assert.Equal(XofWrapper.MaxOutputLength, Xof.TurboShake128(data, XofWrapper.MaxOutputLength).Length);
            Assert.Equal(32, Xof.AsconCxof128(data, 32, new byte[XofWrapper.MaxAsconCustomizationLength]).Length);
            Assert.Equal(CasErrorCode.InvalidParameters, Assert.Throws<CasException>(() => Xof.AsconCxof128(data, 32, new byte[XofWrapper.MaxAsconCustomizationLength + 1])).ErrorCode);
        }

        // Runs whole-byte messages. An output that isn't whole bytes ends in a partial byte: these
        // functions fill a byte from its least significant bit, and NIST's SHAKE and cSHAKE files
        // (not the Ascon ones) then shift the leftover bits to the top of the byte.
        private static string? Check(AcvpFile.Case c, Func<byte[], int, byte[]> hash, bool leftAligned = false)
        {
            if (c.Int("len") % 8 != 0)
            {
                return VectorSuite.Skip;
            }
            int bits = c.Int("outLen");
            byte[] expected = c.Hex("md");
            byte[] actual = hash(c.Hex("msg").Take(c.Int("len") / 8).ToArray(), (bits + 7) / 8);
            if (bits % 8 != 0)
            {
                actual[^1] &= (byte)((1 << (bits % 8)) - 1);
                if (leftAligned)
                {
                    actual[^1] <<= 8 - bits % 8;
                }
            }
            return actual.SequenceEqual(expected) ? null : $"mismatched (outLen {bits})";
        }
    }
}
