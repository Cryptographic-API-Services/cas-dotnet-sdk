using System;

namespace CasDotnetSdk.PQC.Types
{
    /// <summary>
    /// The result of an ML-KEM or X-Wing encapsulation: the <see cref="Ciphertext"/> (1568 bytes for
    /// ML-KEM-1024) to send to the holder of the secret key, and the 32-byte <see cref="SharedSecret"/>
    /// the sender derives locally.
    /// </summary>
    public class MLKemEncapsulateResult
    {
        public byte[] Ciphertext { get; set; } = Array.Empty<byte>();
        public byte[] SharedSecret { get; set; } = Array.Empty<byte>();
    }
}
