using System;

namespace CasDotnetSdk.PQC.Types
{
    /// <summary>
    /// An ML-KEM (FIPS 203) or X-Wing key pair. The <see cref="SecretKey"/> is the decapsulation key
    /// and the <see cref="PublicKey"/> is the encapsulation key (3168 and 1568 bytes for ML-KEM-1024).
    /// </summary>
    public class MLKemKeyPair
    {
        public byte[] SecretKey { get; set; } = Array.Empty<byte>();
        public byte[] PublicKey { get; set; } = Array.Empty<byte>();
    }
}
