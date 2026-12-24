using System;

namespace CasDotnetSdk.PQC.Types
{
    /// <summary>
    /// An ML-DSA (FIPS 204) key pair. The <see cref="SigningKey"/> is the 32-byte private seed and
    /// the <see cref="VerificationKey"/> is the public key (1952 bytes for ML-DSA-65).
    /// </summary>
    public class MLDSAKeyPair
    {
        public byte[] SigningKey { get; set; } = Array.Empty<byte>();
        public byte[] VerificationKey { get; set; } = Array.Empty<byte>();
    }
}
