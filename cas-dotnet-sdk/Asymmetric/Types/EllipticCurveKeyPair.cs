namespace CasDotnetSdk.Asymmetric.Types
{
    /// <summary>
    /// An elliptic-curve key pair as PEM text: <see cref="PrivateKey"/> is PKCS#8 and
    /// <see cref="PublicKey"/> is SPKI, the formats .NET's <c>ImportFromPem</c> and OpenSSL read.
    /// A .NET string can't be wiped from memory, so keep the private key's lifetime short.
    /// </summary>
    public class EllipticCurveKeyPair
    {
        public string PrivateKey { get; set; } = string.Empty;
        public string PublicKey { get; set; } = string.Empty;
    }
}
