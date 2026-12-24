namespace CasDotnetSdk.PQC.Types
{
    /// <summary>
    /// An ML-KEM (FIPS 203) parameter set. Keys and ciphertexts are not interchangeable between sets.
    /// The shared secret is 32 bytes for all of them.
    /// </summary>
    public enum MLKEMParameterSet
    {
        /// <summary>ML-KEM-512, NIST category 1: 1632-byte secret key, 800-byte public key, 768-byte ciphertext.</summary>
        MLKEM512 = 512,
        /// <summary>ML-KEM-768, NIST category 3: 2400-byte secret key, 1184-byte public key, 1088-byte ciphertext.</summary>
        MLKEM768 = 768,
        /// <summary>ML-KEM-1024, NIST category 5: 3168-byte secret key, 1568-byte public key, 1568-byte ciphertext.</summary>
        MLKEM1024 = 1024,
    }

    /// <summary>
    /// An ML-DSA (FIPS 204) parameter set. Keys and signatures are not interchangeable between sets.
    /// The signing key is a 32-byte seed for all of them.
    /// </summary>
    public enum MLDSAParameterSet
    {
        /// <summary>ML-DSA-44, NIST category 2: 1312-byte verification key, 2420-byte signature.</summary>
        MLDSA44 = 44,
        /// <summary>ML-DSA-65, NIST category 3: 1952-byte verification key, 3309-byte signature.</summary>
        MLDSA65 = 65,
        /// <summary>ML-DSA-87, NIST category 5: 2592-byte verification key, 4627-byte signature.</summary>
        MLDSA87 = 87,
    }

    /// <summary>
    /// An SLH-DSA (FIPS 205) parameter set. The number is the security level, <c>s</c> sets have small
    /// signatures and slow signing, and <c>f</c> sets have fast signing and larger signatures. Keys and
    /// signatures are not interchangeable between sets. The numeric values are the native library's and
    /// must not change.
    /// </summary>
    public enum SLHDSAParameterSet : uint
    {
        /// <summary>SLH-DSA-SHA2-128s: 64-byte signing key, 32-byte verification key, 7,856-byte signature.</summary>
        Sha2_128s = 0,
        /// <summary>SLH-DSA-SHA2-128f: 64-byte signing key, 32-byte verification key, 17,088-byte signature.</summary>
        Sha2_128f = 1,
        /// <summary>SLH-DSA-SHA2-192s: 96-byte signing key, 48-byte verification key, 16,224-byte signature.</summary>
        Sha2_192s = 2,
        /// <summary>SLH-DSA-SHA2-192f: 96-byte signing key, 48-byte verification key, 35,664-byte signature.</summary>
        Sha2_192f = 3,
        /// <summary>SLH-DSA-SHA2-256s: 128-byte signing key, 64-byte verification key, 29,792-byte signature.</summary>
        Sha2_256s = 4,
        /// <summary>SLH-DSA-SHA2-256f: 128-byte signing key, 64-byte verification key, 49,856-byte signature.</summary>
        Sha2_256f = 5,
        /// <summary>SLH-DSA-SHAKE-128s: 64-byte signing key, 32-byte verification key, 7,856-byte signature.</summary>
        Shake_128s = 6,
        /// <summary>SLH-DSA-SHAKE-128f: 64-byte signing key, 32-byte verification key, 17,088-byte signature.</summary>
        Shake_128f = 7,
        /// <summary>SLH-DSA-SHAKE-192s: 96-byte signing key, 48-byte verification key, 16,224-byte signature.</summary>
        Shake_192s = 8,
        /// <summary>SLH-DSA-SHAKE-192f: 96-byte signing key, 48-byte verification key, 35,664-byte signature.</summary>
        Shake_192f = 9,
        /// <summary>SLH-DSA-SHAKE-256s: 128-byte signing key, 64-byte verification key, 29,792-byte signature.</summary>
        Shake_256s = 10,
        /// <summary>SLH-DSA-SHAKE-256f: 128-byte signing key, 64-byte verification key, 49,856-byte signature.</summary>
        Shake_256f = 11,
    }
}
