using System.Text;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.PQC;
using CasDotnetSdk.PQC.Types;
using CasDotnetSdkTests.Nist;
using Xunit;

namespace CasDotnetSdkTests
{
    /// <summary>
    /// Every ML-KEM, ML-DSA and SLH-DSA parameter set, with context strings. The tests of the default
    /// sets are in the wrapper test classes and <c>NistPqcTests</c>.
    /// </summary>
    public class PqcParameterSetTests
    {
        private static readonly byte[] Message = Encoding.UTF8.GetBytes("Hello World");
        private static readonly byte[] Context = Encoding.UTF8.GetBytes("invoices");

        public static IEnumerable<object[]> SlhDsaSets() => Enum.GetValues<SLHDSAParameterSet>().Select(s => new object[] { s });

        [Fact]
        public void DefaultsAreUnchanged()
        {
            Assert.Equal(MLKEMParameterSet.MLKEM1024, new MLKEMWrapper().ParameterSet);
            Assert.Equal(MLDSAParameterSet.MLDSA65, new MLDSAWrapper().ParameterSet);
            Assert.Equal(SLHDSAParameterSet.Shake_128f, new SLHDSAWrapper().ParameterSet);
        }

        [Fact]
        public void UnknownParameterSetsAreRefused()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new MLKEMWrapper(0));
            Assert.Throws<ArgumentOutOfRangeException>(() => new MLDSAWrapper(0));
            Assert.Throws<ArgumentOutOfRangeException>(() => new SLHDSAWrapper((SLHDSAParameterSet)12));
        }

        [Theory]
        [InlineData(MLKEMParameterSet.MLKEM512, 1632, 800, 768)]
        [InlineData(MLKEMParameterSet.MLKEM768, 2400, 1184, 1088)]
        [InlineData(MLKEMParameterSet.MLKEM1024, 3168, 1568, 1568)]
        public void MlKemRoundTrip(MLKEMParameterSet set, int secretKey, int publicKey, int ciphertext)
        {
            var wrapper = new MLKEMWrapper(set);
            MLKemKeyPair keys = wrapper.GenerateKeyPair();
            Assert.Equal((secretKey, publicKey), (keys.SecretKey.Length, keys.PublicKey.Length));
            MLKemEncapsulateResult sent = wrapper.Encapsulate(keys.PublicKey);
            Assert.Equal((ciphertext, 32), (sent.Ciphertext.Length, sent.SharedSecret.Length));
            Assert.Equal(sent.SharedSecret, wrapper.Decapsulate(keys.SecretKey, sent.Ciphertext));

            var other = new MLKEMWrapper(set == MLKEMParameterSet.MLKEM512 ? MLKEMParameterSet.MLKEM768 : MLKEMParameterSet.MLKEM512);
            Assert.Throws<CasException>(() => other.Encapsulate(keys.PublicKey));
            Assert.Throws<CasException>(() => other.Decapsulate(keys.SecretKey, sent.Ciphertext));
        }

        // Encapsulation is skipped: it needs the caller to supply the randomness m.
        [Fact]
        public void MlKemMatchesNist()
        {
            VectorSuite.Acvp("ML-KEM-encapDecap-FIPS203", "ML-KEM", "encapDecap", 90, 75, c =>
            {
                var wrapper = new MLKEMWrapper(Enum.Parse<MLKEMParameterSet>(c.String("parameterSet").Replace("-", "")));
                switch (c.String("function"))
                {
                    case "decapsulation":
                        return wrapper.Decapsulate(c.Hex("dk"), c.Hex("c")).SequenceEqual(c.Hex("k")) ? null : "mismatched";
                    case "encapsulationKeyCheck":
                        return VectorSuite.Accepts(() => wrapper.Encapsulate(c.Hex("ek")).SharedSecret.Length == 32) == c.Bool("testPassed") ? null : "wrong answer for the public key";
                    case "decapsulationKeyCheck":
                        int length = wrapper.ParameterSet switch { MLKEMParameterSet.MLKEM512 => 768, MLKEMParameterSet.MLKEM768 => 1088, _ => 1568 };
                        return VectorSuite.Accepts(() => wrapper.Decapsulate(c.Hex("dk"), new byte[length]).Length == 32) == c.Bool("testPassed") ? null : "wrong answer for the secret key";
                    default:
                        return VectorSuite.Skip;
                }
            });
        }

        [Theory]
        [InlineData(MLKEMParameterSet.MLKEM512, "wycheproof_mlkem_512_decaps.json", 9)]
        [InlineData(MLKEMParameterSet.MLKEM768, "wycheproof_mlkem_768_decaps.json", 9)]
        public void MlKemMatchesWycheproof(MLKEMParameterSet set, string file, int vectors)
        {
            var wrapper = new MLKEMWrapper(set);
            VectorSuite.Wycheproof(file, vectors, 0, (_, t) =>
            {
                if (t.Text("result") == "valid")
                {
                    return wrapper.Decapsulate(t.Hex("dk"), t.Hex("c")).SequenceEqual(t.Hex("K")) ? null : "mismatched";
                }
                return VectorSuite.Accepts(() => wrapper.Decapsulate(t.Hex("dk"), t.Hex("c")).Length >= 0) ? "an invalid key or ciphertext was accepted" : null;
            });
        }

        [Theory]
        [InlineData(MLDSAParameterSet.MLDSA44, 1312, 2420)]
        [InlineData(MLDSAParameterSet.MLDSA65, 1952, 3309)]
        [InlineData(MLDSAParameterSet.MLDSA87, 2592, 4627)]
        public void MlDsaSignAndVerify(MLDSAParameterSet set, int verificationKey, int signatureLength)
        {
            var wrapper = new MLDSAWrapper(set);
            MLDSAKeyPair keys = wrapper.GenerateSigningAndVerificationKey();
            Assert.Equal((32, verificationKey), (keys.SigningKey.Length, keys.VerificationKey.Length));
            CheckSignatures(signatureLength,
                (m, c) => c == null ? wrapper.Sign(keys.SigningKey, m) : wrapper.Sign(keys.SigningKey, m, c),
                (s, m, c) => c == null ? wrapper.Verify(keys.VerificationKey, s, m) : wrapper.Verify(keys.VerificationKey, s, m, c));

            var other = new MLDSAWrapper(set == MLDSAParameterSet.MLDSA44 ? MLDSAParameterSet.MLDSA65 : MLDSAParameterSet.MLDSA44);
            Assert.False(VectorSuite.Accepts(() => other.Verify(keys.VerificationKey, wrapper.Sign(keys.SigningKey, Message), Message)));
            Assert.Throws<ArgumentNullException>(() => wrapper.Sign(null!, Message));
            Assert.Throws<ArgumentNullException>(() => wrapper.Verify(keys.VerificationKey, null!, Message));
        }

        // The external, pure interface, now with every context string.
        [Fact]
        public void MlDsaVerifyMatchesNist()
        {
            VectorSuite.Acvp("ML-DSA-sigVer-FIPS204", "ML-DSA", "sigVer", 45, 135, c =>
            {
                if (c.String("signatureInterface") != "external" || c.String("preHash") != "pure")
                {
                    return VectorSuite.Skip;
                }
                var wrapper = new MLDSAWrapper(Enum.Parse<MLDSAParameterSet>(c.String("parameterSet").Replace("-", "")));
                bool actual = VectorSuite.Accepts(() => wrapper.Verify(c.Hex("pk"), c.Hex("signature"), c.Hex("message"), Convert.FromHexString(c.Context)));
                return actual == c.Bool("testPassed") ? null : $"got {actual}";
            });
        }

        // No API returns the public key of a seed, so a signature from NIST's seed must verify under
        // NIST's public key.
        [Fact]
        public void MlDsaSeedsMatchNist()
        {
            VectorSuite.Acvp("ML-DSA-keyGen-FIPS204", "ML-DSA", "keyGen", 75, 0, c =>
            {
                var wrapper = new MLDSAWrapper(Enum.Parse<MLDSAParameterSet>(c.String("parameterSet").Replace("-", "")));
                return wrapper.Verify(c.Hex("pk"), wrapper.Sign(c.Hex("seed"), Message), Message) ? null : "the signature didn't verify";
            });
        }

        [Theory]
        [InlineData(MLDSAParameterSet.MLDSA44, "wycheproof_mldsa_44_verify.json", 180)]
        [InlineData(MLDSAParameterSet.MLDSA65, "wycheproof_mldsa_65_verify.json", 210)]
        [InlineData(MLDSAParameterSet.MLDSA87, "wycheproof_mldsa_87_verify.json", 241)]
        public void MlDsaVerifyMatchesWycheproof(MLDSAParameterSet set, string file, int vectors)
        {
            var wrapper = new MLDSAWrapper(set);
            VectorSuite.Wycheproof(file, vectors, 0, (g, t) =>
            {
                byte[] context = t.TryGetProperty("ctx", out _) ? t.Hex("ctx") : Array.Empty<byte>();
                bool actual = VectorSuite.Accepts(() => wrapper.Verify(g.Hex("publicKey"), t.Hex("sig"), t.Hex("msg"), context));
                return actual == (t.Text("result") == "valid") ? null : $"got {actual}";
            });
        }

        // Skips a precomputed mu (no message) and hedged signing: the SDK has neither.
        [Theory]
        [InlineData(MLDSAParameterSet.MLDSA44, "wycheproof_mldsa_44_sign.json", 77, 9)]
        [InlineData(MLDSAParameterSet.MLDSA65, "wycheproof_mldsa_65_sign.json", 87, 18)]
        [InlineData(MLDSAParameterSet.MLDSA87, "wycheproof_mldsa_87_sign.json", 78, 18)]
        public void MlDsaSignMatchesWycheproof(MLDSAParameterSet set, string file, int run, int skipped)
        {
            var wrapper = new MLDSAWrapper(set);
            VectorSuite.Wycheproof(file, run, skipped, (g, t) =>
            {
                if (!t.TryGetProperty("msg", out _) || (t.TryGetProperty("rnd", out _) && t.Text("rnd").Trim('0').Length > 0))
                {
                    return VectorSuite.Skip;
                }
                byte[] context = t.TryGetProperty("ctx", out _) ? t.Hex("ctx") : Array.Empty<byte>();
                if (t.Text("result") == "valid")
                {
                    return wrapper.Sign(g.Hex("privateSeed"), t.Hex("msg"), context).SequenceEqual(t.Hex("sig")) ? null : "mismatched";
                }
                return VectorSuite.Accepts(() => wrapper.Sign(g.Hex("privateSeed"), t.Hex("msg"), context).Length >= 0) ? "an invalid key or context was accepted" : null;
            });
        }

        [Theory]
        [MemberData(nameof(SlhDsaSets))]
        public void SlhDsaSignAndVerify(SLHDSAParameterSet set)
        {
            string name = set.ToString();
            int n = name.Contains("128") ? 16 : name.Contains("192") ? 24 : 32;
            int signatureLength = name[^4..] switch { "128s" => 7856, "128f" => 17088, "192s" => 16224, "192f" => 35664, "256s" => 29792, _ => 49856 };
            var wrapper = new SLHDSAWrapper(set);
            SLHDSAKeyPair keys = wrapper.GenerateSigningAndVerificationKey();
            Assert.Equal((4 * n, 2 * n), (keys.SigningKey.Length, keys.VerificationKey.Length));
            CheckSignatures(signatureLength,
                (m, c) => c == null ? wrapper.Sign(keys.SigningKey, m) : wrapper.Sign(keys.SigningKey, m, c),
                (s, m, c) => c == null ? wrapper.Verify(keys.VerificationKey, s, m) : wrapper.Verify(keys.VerificationKey, s, m, c));
        }

        // Pure, external, deterministic signatures of every set, with context strings.
        [Fact]
        public void SlhDsaSignMatchesNist()
        {
            static bool Runs(AcvpFile.Case c) => c.String("signatureInterface") == "external" && c.String("preHash") == "pure" && c.Bool("deterministic");

            // The "s" sets take about a second per signature, so sign on every core first.
            Dictionary<int, byte[]> signatures = AcvpFile.Load("SLH-DSA-sigGen-FIPS205", "SLH-DSA", "sigGen")
                .Where(Runs)
                .AsParallel()
                .Select(c => (c.TcId, Signature: SlhDsa(c).Sign(c.Hex("sk"), c.Hex("message"), Convert.FromHexString(c.Context))))
                .ToDictionary(r => r.TcId, r => r.Signature);
            VectorSuite.Acvp("SLH-DSA-sigGen-FIPS205", "SLH-DSA", "sigGen", 84, 540, c =>
                !Runs(c) ? VectorSuite.Skip : signatures[c.TcId].SequenceEqual(c.Hex("signature")) ? null : "mismatched");
        }

        [Fact]
        public void SlhDsaVerifyMatchesNist()
        {
            VectorSuite.Acvp("SLH-DSA-sigVer-FIPS205", "SLH-DSA", "sigVer", 168, 336, c =>
            {
                if (c.String("signatureInterface") != "external" || c.String("preHash") != "pure")
                {
                    return VectorSuite.Skip;
                }
                bool actual = VectorSuite.Accepts(() => SlhDsa(c).Verify(c.Hex("pk"), c.Hex("signature"), c.Hex("message"), Convert.FromHexString(c.Context)));
                return actual == c.Bool("testPassed") ? null : $"got {actual} ({c.String("reason")})";
            });
        }

        private static SLHDSAWrapper SlhDsa(AcvpFile.Case c)
        {
            // SLH-DSA-SHA2-128s is Sha2_128s.
            string[] parts = c.String("parameterSet").Split('-');
            return new SLHDSAWrapper(Enum.Parse<SLHDSAParameterSet>($"{parts[2]}_{parts[3]}", ignoreCase: true));
        }

        private static void CheckSignatures(int signatureLength, Func<byte[], byte[]?, byte[]> sign, Func<byte[], byte[], byte[]?, bool> verify)
        {
            byte[] plain = sign(Message, null);
            byte[] bound = sign(Message, Context);
            Assert.Equal(signatureLength, plain.Length);
            Assert.True(verify(plain, Message, null));
            Assert.True(verify(plain, Message, Array.Empty<byte>()));
            Assert.True(verify(bound, Message, Context));
            Assert.False(verify(plain, Message, Context));
            Assert.False(verify(bound, Message, null));
            Assert.False(verify(bound, Context, Context));
            plain[0] ^= 1;
            Assert.False(verify(plain, Message, null));
            Assert.Throws<ArgumentException>(() => sign(Message, new byte[256]));
            Assert.Throws<ArgumentException>(() => verify(bound, Message, new byte[256]));
        }
    }
}
