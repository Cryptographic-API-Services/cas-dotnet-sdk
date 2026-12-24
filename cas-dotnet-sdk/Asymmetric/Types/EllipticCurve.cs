namespace CasDotnetSdk.Asymmetric.Types
{
    /// <summary>
    /// A curve for <c>ECDSAWrapper</c> and <c>ECDHWrapper</c>. The numeric values are the native
    /// library's and must not change.
    /// </summary>
    public enum EllipticCurve : uint
    {
        /// <summary>NIST P-256 (secp256r1). ECDSA hashes with SHA-256 (ES256).</summary>
        P256 = 0,
        /// <summary>NIST P-384 (secp384r1). ECDSA hashes with SHA-384 (ES384).</summary>
        P384 = 1,
        /// <summary>NIST P-521 (secp521r1). ECDSA hashes with SHA-512 (ES512).</summary>
        P521 = 2,
        /// <summary>secp256k1, used by Bitcoin and Ethereum. ECDSA hashes with SHA-256 (ES256K).</summary>
        Secp256k1 = 3,
    }
}
