using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CasDotnetSdk.Asymmetric.Types;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.KeyExchange;
using CasDotnetSdk.Signatures;
using Xunit;

namespace CasDotnetSdkTests.Tests
{
    /// <summary>
    /// ECDSA and ECDH against Wycheproof, NIST's deterministic ECDSA vectors and .NET's own ECDSA/ECDH.
    /// </summary>
    public class EllipticCurveTests
    {
        private static readonly ECDSAWrapper Ecdsa = new ECDSAWrapper();
        private static readonly ECDHWrapper Ecdh = new ECDHWrapper();
        private static readonly byte[] Message = Encoding.UTF8.GetBytes("Hello World");

        public static IEnumerable<object[]> Curves() => Enum.GetValues<EllipticCurve>().Select(c => new object[] { c });

        [Theory]
        [InlineData("secp256r1_sha256", EllipticCurve.P256, 484, 262)]
        [InlineData("secp384r1_sha384", EllipticCurve.P384, 504, 280)]
        [InlineData("secp521r1_sha512", EllipticCurve.P521, 542, 318)]
        [InlineData("secp256k1_sha256", EllipticCurve.Secp256k1, 476, 252)]
        public void EcdsaMatchesWycheproof(string name, EllipticCurve curve, int derVectors, int p1363Vectors)
        {
            VectorSuite.Wycheproof($"wycheproof_ecdsa_{name}.json", derVectors, 0,
                (g, t) => CheckSignature(t, () => Ecdsa.VerifyDer(curve, g.Text("publicKeyPem"), t.Hex("msg"), t.Hex("sig"))));
            VectorSuite.Wycheproof($"wycheproof_ecdsa_{name}_p1363.json", p1363Vectors, 0,
                (g, t) => CheckSignature(t, () => Ecdsa.Verify(curve, g.Text("publicKeyPem"), t.Hex("msg"), t.Hex("sig"))));
        }

        // The Bitcoin file marks high-S signatures invalid.
        [Fact]
        public void LowSVerifyMatchesWycheproofBitcoin()
        {
            VectorSuite.Wycheproof("wycheproof_ecdsa_secp256k1_sha256_bitcoin.json", 464, 0,
                (g, t) => CheckSignature(t, () => Ecdsa.VerifySecp256k1LowSDer(g.Text("publicKeyPem"), t.Hex("msg"), t.Hex("sig"))));
        }

        // RFC 6979 signatures: only each curve's own hash runs, since the SDK fixes it. The SP 800-106
        // groups randomize the message before hashing it, which the SDK doesn't do.
        [Fact]
        public void SignMatchesNist()
        {
            VectorSuite.Acvp("DetECDSA-SigGen-FIPS186-5", "DetECDSA", "sigGen", 33, 2607, c =>
            {
                (EllipticCurve Curve, int Length)? target = (c.String("curve"), c.String("hashAlg")) switch
                {
                    ("P-256", "SHA2-256") => (EllipticCurve.P256, 32),
                    ("P-384", "SHA2-384") => (EllipticCurve.P384, 48),
                    ("P-521", "SHA2-512") => (EllipticCurve.P521, 66),
                    _ => null,
                };
                if (target == null || c.TryGet("conformance", out _))
                {
                    return VectorSuite.Skip;
                }
                (EllipticCurve curve, int length) = target.Value;
                byte[] expected = Fixed(c.Hex("r"), length).Concat(Fixed(c.Hex("s"), length)).ToArray();
                string privateKey = Sec1Pem(curve, Fixed(c.Hex("d"), length));
                return Ecdsa.Sign(curve, privateKey, c.Hex("message")).SequenceEqual(expected) ? null : "mismatched";
            });
        }

        [Theory]
        [MemberData(nameof(Curves))]
        public void EcdsaSignAndVerify(EllipticCurve curve)
        {
            EllipticCurveKeyPair keys = Ecdsa.GenerateKeyPair(curve);
            Assert.StartsWith("-----BEGIN PRIVATE KEY-----", keys.PrivateKey);
            Assert.StartsWith("-----BEGIN PUBLIC KEY-----", keys.PublicKey);

            byte[] signature = Ecdsa.Sign(curve, keys.PrivateKey, Message);
            byte[] der = Ecdsa.SignDer(curve, keys.PrivateKey, Message);
            Assert.Equal(curve switch { EllipticCurve.P384 => 96, EllipticCurve.P521 => 132, _ => 64 }, signature.Length);
            Assert.Equal(signature, Ecdsa.Sign(curve, keys.PrivateKey, Message));
            Assert.True(Ecdsa.Verify(curve, keys.PublicKey, Message, signature));
            Assert.True(Ecdsa.VerifyDer(curve, keys.PublicKey, Message, der));

            // The two encodings aren't interchangeable, and neither accepts another message or key.
            Assert.False(Ecdsa.Verify(curve, keys.PublicKey, Message, der));
            Assert.False(Ecdsa.VerifyDer(curve, keys.PublicKey, Message, signature));
            Assert.False(Ecdsa.Verify(curve, keys.PublicKey, Array.Empty<byte>(), signature));
            Assert.False(Ecdsa.Verify(curve, Ecdsa.GenerateKeyPair(curve).PublicKey, Message, signature));
            Assert.True(Ecdsa.Verify(curve, keys.PublicKey, Array.Empty<byte>(), Ecdsa.Sign(curve, keys.PrivateKey, Array.Empty<byte>())));
        }

        // .NET has no secp256k1 on macOS, so only the NIST curves are checked against it.
        [Theory]
        [InlineData(EllipticCurve.P256)]
        [InlineData(EllipticCurve.P384)]
        [InlineData(EllipticCurve.P521)]
        public void EcdsaInteroperatesWithDotnet(EllipticCurve curve)
        {
            HashAlgorithmName hash = curve switch { EllipticCurve.P256 => HashAlgorithmName.SHA256, EllipticCurve.P384 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
            EllipticCurveKeyPair keys = Ecdsa.GenerateKeyPair(curve);
            using ECDsa theirPrivate = ECDsa.Create();
            using ECDsa theirPublic = ECDsa.Create();
            theirPrivate.ImportFromPem(keys.PrivateKey);
            theirPublic.ImportFromPem(keys.PublicKey);

            Assert.True(theirPublic.VerifyData(Message, Ecdsa.Sign(curve, keys.PrivateKey, Message), hash));
            Assert.True(theirPublic.VerifyData(Message, Ecdsa.SignDer(curve, keys.PrivateKey, Message), hash, DSASignatureFormat.Rfc3279DerSequence));
            Assert.True(Ecdsa.Verify(curve, keys.PublicKey, Message, theirPrivate.SignData(Message, hash)));
            Assert.True(Ecdsa.VerifyDer(curve, keys.PublicKey, Message, theirPrivate.SignData(Message, hash, DSASignatureFormat.Rfc3279DerSequence)));
        }

        // The high-S form (r, n - s) of a signature is valid ECDSA, but not to the low-S verifiers.
        [Fact]
        public void LowSVerifyRejectsHighS()
        {
            EllipticCurveKeyPair keys = Ecdsa.GenerateKeyPair(EllipticCurve.Secp256k1);
            byte[] low = Ecdsa.Sign(EllipticCurve.Secp256k1, keys.PrivateKey, Message);
            byte[] lowDer = Ecdsa.SignDer(EllipticCurve.Secp256k1, keys.PrivateKey, Message);

            var n = new System.Numerics.BigInteger(Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"), isUnsigned: true, isBigEndian: true);
            var r = new System.Numerics.BigInteger(low.AsSpan(0, 32), isUnsigned: true, isBigEndian: true);
            var s = n - new System.Numerics.BigInteger(low.AsSpan(32), isUnsigned: true, isBigEndian: true);
            byte[] high = low.Take(32).Concat(Fixed(s.ToByteArray(isUnsigned: true, isBigEndian: true), 32)).ToArray();
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteInteger(r);
                writer.WriteInteger(s);
            }
            byte[] highDer = writer.Encode();

            Assert.True(Ecdsa.Verify(EllipticCurve.Secp256k1, keys.PublicKey, Message, high));
            Assert.True(Ecdsa.VerifyDer(EllipticCurve.Secp256k1, keys.PublicKey, Message, highDer));
            Assert.False(Ecdsa.VerifySecp256k1LowS(keys.PublicKey, Message, high));
            Assert.False(Ecdsa.VerifySecp256k1LowSDer(keys.PublicKey, Message, highDer));

            Assert.True(Ecdsa.VerifySecp256k1LowS(keys.PublicKey, Message, low));
            Assert.True(Ecdsa.VerifySecp256k1LowSDer(keys.PublicKey, Message, lowDer));
            Assert.False(Ecdsa.VerifySecp256k1LowS(keys.PublicKey, Array.Empty<byte>(), low));
            AssertBadKey(() => Ecdsa.VerifySecp256k1LowS(Ecdsa.GenerateKeyPair(EllipticCurve.P256).PublicKey, Message, low));
        }

        // Invalid public keys must be refused. "acceptable" vectors (unusual PEM or curve encodings)
        // may be refused, but must give the right secret if they aren't.
        [Theory]
        [InlineData("secp256r1_pem", EllipticCurve.P256, 612)]
        [InlineData("secp384r1_pem", EllipticCurve.P384, 1047)]
        [InlineData("secp521r1_pem", EllipticCurve.P521, 916)]
        [InlineData("secp256k1", EllipticCurve.Secp256k1, 752)]
        public void EcdhMatchesWycheproof(string name, EllipticCurve curve, int vectors)
        {
            VectorSuite.Wycheproof($"wycheproof_ecdh_{name}.json", vectors, 0, (g, t) =>
            {
                bool pem = g.Text("encoding") == "pem";
                // The secp256k1 file has a DER public key and a bare private scalar.
                string publicKey = pem ? t.Text("public") : new string(PemEncoding.Write("PUBLIC KEY", t.Hex("public")));
                string privateKey = pem ? t.Text("private") : Sec1Pem(curve, Fixed(t.Hex("private"), 32));
                byte[] secret;
                try
                {
                    secret = Ecdh.GenerateSharedSecret(curve, privateKey, publicKey);
                }
                catch (CasException ex) when (ex.ErrorCode == CasErrorCode.InvalidPemKey)
                {
                    return t.Text("result") == "valid" ? "a valid key was refused" : null;
                }
                if (t.Text("result") == "invalid")
                {
                    return "an invalid key was accepted";
                }
                return secret.SequenceEqual(t.Hex("shared")) ? null : "mismatched";
            });
        }

        [Theory]
        [MemberData(nameof(Curves))]
        public void EcdhBothSidesAgree(EllipticCurve curve)
        {
            EllipticCurveKeyPair alice = Ecdh.GenerateKeyPair(curve);
            EllipticCurveKeyPair bob = Ecdh.GenerateKeyPair(curve);
            byte[] secret = Ecdh.GenerateSharedSecret(curve, alice.PrivateKey, bob.PublicKey);
            Assert.Equal(curve switch { EllipticCurve.P384 => 48, EllipticCurve.P521 => 66, _ => 32 }, secret.Length);
            Assert.Equal(secret, Ecdh.GenerateSharedSecret(curve, bob.PrivateKey, alice.PublicKey));

            EllipticCurve other = curve == EllipticCurve.P256 ? EllipticCurve.P384 : EllipticCurve.P256;
            AssertBadKey(() => Ecdh.GenerateSharedSecret(curve, alice.PrivateKey, Ecdh.GenerateKeyPair(other).PublicKey));
            AssertBadKey(() => Ecdh.GenerateSharedSecret(other, alice.PrivateKey, bob.PublicKey));
        }

        [Fact]
        public void ChecksItsArguments()
        {
            const EllipticCurve Unknown = (EllipticCurve)4;
            Assert.Throws<ArgumentOutOfRangeException>(() => Ecdsa.GenerateKeyPair(Unknown));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ecdsa.Sign(Unknown, "", Message));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ecdsa.Verify(Unknown, "", Message, Message));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ecdh.GenerateKeyPair(Unknown));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ecdh.GenerateSharedSecret(Unknown, "", ""));
            Assert.Throws<ArgumentNullException>(() => Ecdsa.Sign(EllipticCurve.P256, null!, Message));
            Assert.Throws<ArgumentNullException>(() => Ecdsa.SignDer(EllipticCurve.P256, "", null!));
            Assert.Throws<ArgumentNullException>(() => Ecdsa.VerifyDer(EllipticCurve.P256, "", Message, null!));
            Assert.Throws<ArgumentNullException>(() => Ecdh.GenerateSharedSecret(EllipticCurve.P256, "", null!));
            AssertBadKey(() => Ecdsa.Sign(EllipticCurve.P256, "not a key", Message));
            AssertBadKey(() => Ecdsa.Verify(EllipticCurve.P256, "not a key", Message, new byte[64]));
            AssertBadKey(() => Ecdsa.Sign(EllipticCurve.P256, Ecdsa.GenerateKeyPair(EllipticCurve.P384).PrivateKey, Message));
        }

        private static string? CheckSignature(JsonElement test, Func<bool> verify)
        {
            bool valid = test.Text("result") == "valid";
            return VectorSuite.Accepts(verify) == valid ? null : valid ? "a valid signature was rejected" : "an invalid signature was accepted";
        }

        private static void AssertBadKey(Action call)
        {
            Assert.Equal(CasErrorCode.InvalidPemKey, Assert.Throws<CasException>(call).ErrorCode);
        }

        /// <summary>Left-pads a big-endian integer, or drops its leading zeros, to a fixed length.</summary>
        private static byte[] Fixed(byte[] value, int length)
        {
            byte[] trimmed = value.SkipWhile(b => b == 0).ToArray();
            return new byte[length - trimmed.Length].Concat(trimmed).ToArray();
        }

        /// <summary>A bare private scalar as a SEC1 "EC PRIVATE KEY" PEM.</summary>
        private static string Sec1Pem(EllipticCurve curve, byte[] privateKey)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.WriteOctetString(privateKey);
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    writer.WriteObjectIdentifier(curve switch
                    {
                        EllipticCurve.P256 => "1.2.840.10045.3.1.7",
                        EllipticCurve.P384 => "1.3.132.0.34",
                        EllipticCurve.P521 => "1.3.132.0.35",
                        _ => "1.3.132.0.10",
                    });
                }
            }
            return new string(PemEncoding.Write("EC PRIVATE KEY", writer.Encode()));
        }
    }
}
