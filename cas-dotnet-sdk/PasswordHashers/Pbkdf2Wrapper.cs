using CasCoreLib;
using CasDotnetSdk.Helpers;
using CasDotnetSdk.PasswordHashers.Types;
using System;
using System.Security.Cryptography;

namespace CasDotnetSdk.PasswordHashers
{
    /// <summary>
    /// PBKDF2 key derivation from a password. The <c>DeriveSha*</c> methods use HMAC-SHA-2 and give the
    /// same keys as .NET's <c>Rfc2898DeriveBytes</c>, WebCrypto and OpenSSL; <c>Derive</c> uses
    /// HMAC-SHA3-256.
    /// <para>
    /// PBKDF2 is for interoperability and for policies that require it. It is easier to attack with
    /// GPUs than <see cref="Argon2Wrapper"/>, which is the better choice otherwise. It derives a key
    /// rather than a self-describing hash string, so it is not an <see cref="IPasswordHasherBase"/>.
    /// </para>
    /// </summary>
    public unsafe class Pbkdf2Wrapper
    {
        /// <summary>The smallest iteration count accepted, and the default.</summary>
        public const int MinIterations = 600_000;
        /// <summary>The smallest salt accepted, in bytes.</summary>
        public const int MinSaltLength = 16;
        /// <summary>The largest key length accepted by the <c>DeriveSha*</c> methods, in bytes.</summary>
        public const int MaxKeyLength = 1024;

        private delegate Pbkdf2DerivationResult DeriveFn(byte* password, nuint passwordLength, uint iterations, nuint keyLength);
        private delegate Pbkdf2DerivedKey DeriveWithSaltFn(byte* password, nuint passwordLength, byte* salt, nuint saltLength, uint iterations, nuint keyLength);

        public Pbkdf2Wrapper()
        {
        }

        /// <summary>
        /// Derives a 32-byte key with PBKDF2-HMAC-SHA3-256 and a newly generated salt.
        /// </summary>
        /// <param name="password">The password. Must not be null or empty.</param>
        /// <param name="iterations">The iteration count, at least <see cref="MinIterations"/>.</param>
        /// <exception cref="ArgumentException"><paramref name="password"/> is null, empty or not valid UTF-16.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> is too small.</exception>
        public Pbkdf2Result Derive(string password, int iterations = MinIterations)
        {
            // The SHA3-256 export has a fixed 32-byte key.
            return DeriveNewSalt(password, iterations, 32, (passwordPtr, passwordLength, count, _) => NativeMethods.pbkdf2_derivation(passwordPtr, passwordLength, count));
        }

        /// <summary>
        /// Derives the 32-byte PBKDF2-HMAC-SHA3-256 key for a stored salt.
        /// </summary>
        /// <param name="password">The password. Must not be null or empty.</param>
        /// <param name="iterations">The iteration count the key was derived with, at least <see cref="MinIterations"/>.</param>
        /// <param name="salt">The stored salt, at least <see cref="MinSaltLength"/> bytes.</param>
        /// <exception cref="ArgumentException"><paramref name="password"/> or <paramref name="salt"/> is null or invalid.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> is too small.</exception>
        public byte[] Derive(string password, int iterations, byte[] salt)
        {
            return DeriveWithSalt(password, iterations, 32, salt, (passwordPtr, passwordLength, saltPtr, saltLength, count, _) => NativeMethods.pbkdf2_derivation_with_salt(passwordPtr, passwordLength, count, saltPtr, saltLength));
        }

        /// <summary>
        /// Derives a key with PBKDF2-HMAC-SHA-256 and a newly generated 16-byte salt.
        /// </summary>
        /// <param name="password">The password. Must not be null or empty.</param>
        /// <param name="iterations">The iteration count, at least <see cref="MinIterations"/>.</param>
        /// <param name="keyLength">The number of bytes to derive, from 1 to <see cref="MaxKeyLength"/>. Default 32.</param>
        /// <exception cref="ArgumentException"><paramref name="password"/> is null, empty or not valid UTF-16.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> or <paramref name="keyLength"/> is outside its range.</exception>
        public Pbkdf2Result DeriveSha256(string password, int iterations = MinIterations, int keyLength = 32)
        {
            return DeriveNewSalt(password, iterations, keyLength, NativeMethods.pbkdf2_sha256_derive);
        }

        /// <summary>
        /// Derives the PBKDF2-HMAC-SHA-256 key for a stored salt.
        /// </summary>
        /// <param name="password">The password. Must not be null or empty.</param>
        /// <param name="iterations">The iteration count the key was derived with, at least <see cref="MinIterations"/>.</param>
        /// <param name="keyLength">The number of bytes to derive, from 1 to <see cref="MaxKeyLength"/>.</param>
        /// <param name="salt">The stored salt, at least <see cref="MinSaltLength"/> bytes.</param>
        /// <exception cref="ArgumentException"><paramref name="password"/> or <paramref name="salt"/> is null or invalid.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> or <paramref name="keyLength"/> is outside its range.</exception>
        public byte[] DeriveSha256(string password, int iterations, int keyLength, byte[] salt)
        {
            return DeriveWithSalt(password, iterations, keyLength, salt, NativeMethods.pbkdf2_sha256_derive_with_salt);
        }

        /// <summary>
        /// Derives a key with PBKDF2-HMAC-SHA-384 and a newly generated 16-byte salt.
        /// </summary>
        /// <param name="password">The password. Must not be null or empty.</param>
        /// <param name="iterations">The iteration count, at least <see cref="MinIterations"/>.</param>
        /// <param name="keyLength">The number of bytes to derive, from 1 to <see cref="MaxKeyLength"/>. Default 32.</param>
        /// <exception cref="ArgumentException"><paramref name="password"/> is null, empty or not valid UTF-16.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> or <paramref name="keyLength"/> is outside its range.</exception>
        public Pbkdf2Result DeriveSha384(string password, int iterations = MinIterations, int keyLength = 32)
        {
            return DeriveNewSalt(password, iterations, keyLength, NativeMethods.pbkdf2_sha384_derive);
        }

        /// <summary>
        /// Derives the PBKDF2-HMAC-SHA-384 key for a stored salt.
        /// </summary>
        /// <param name="password">The password. Must not be null or empty.</param>
        /// <param name="iterations">The iteration count the key was derived with, at least <see cref="MinIterations"/>.</param>
        /// <param name="keyLength">The number of bytes to derive, from 1 to <see cref="MaxKeyLength"/>.</param>
        /// <param name="salt">The stored salt, at least <see cref="MinSaltLength"/> bytes.</param>
        /// <exception cref="ArgumentException"><paramref name="password"/> or <paramref name="salt"/> is null or invalid.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> or <paramref name="keyLength"/> is outside its range.</exception>
        public byte[] DeriveSha384(string password, int iterations, int keyLength, byte[] salt)
        {
            return DeriveWithSalt(password, iterations, keyLength, salt, NativeMethods.pbkdf2_sha384_derive_with_salt);
        }

        /// <summary>
        /// Derives a key with PBKDF2-HMAC-SHA-512 and a newly generated 16-byte salt.
        /// </summary>
        /// <param name="password">The password. Must not be null or empty.</param>
        /// <param name="iterations">The iteration count, at least <see cref="MinIterations"/>.</param>
        /// <param name="keyLength">The number of bytes to derive, from 1 to <see cref="MaxKeyLength"/>. Default 32.</param>
        /// <exception cref="ArgumentException"><paramref name="password"/> is null, empty or not valid UTF-16.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> or <paramref name="keyLength"/> is outside its range.</exception>
        public Pbkdf2Result DeriveSha512(string password, int iterations = MinIterations, int keyLength = 32)
        {
            return DeriveNewSalt(password, iterations, keyLength, NativeMethods.pbkdf2_sha512_derive);
        }

        /// <summary>
        /// Derives the PBKDF2-HMAC-SHA-512 key for a stored salt.
        /// </summary>
        /// <param name="password">The password. Must not be null or empty.</param>
        /// <param name="iterations">The iteration count the key was derived with, at least <see cref="MinIterations"/>.</param>
        /// <param name="keyLength">The number of bytes to derive, from 1 to <see cref="MaxKeyLength"/>.</param>
        /// <param name="salt">The stored salt, at least <see cref="MinSaltLength"/> bytes.</param>
        /// <exception cref="ArgumentException"><paramref name="password"/> or <paramref name="salt"/> is null or invalid.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="iterations"/> or <paramref name="keyLength"/> is outside its range.</exception>
        public byte[] DeriveSha512(string password, int iterations, int keyLength, byte[] salt)
        {
            return DeriveWithSalt(password, iterations, keyLength, salt, NativeMethods.pbkdf2_sha512_derive_with_salt);
        }

        private static Pbkdf2Result DeriveNewSalt(string password, int iterations, int keyLength, DeriveFn native)
        {
            Check(password, iterations, keyLength);

            byte[] passwordBytes = PasswordBytes.Encode(password);
            try
            {
                fixed (byte* passwordPtr = passwordBytes)
                {
                    Pbkdf2DerivationResult result = native(passwordPtr, (nuint)passwordBytes.Length, (uint)iterations, (nuint)keyLength);
                    try
                    {
                        CasErrorHandler.ThrowIfError(result.error_code, "PBKDF2 derivation");
                        return new Pbkdf2Result
                        {
                            Key = NativeByteBuffer.Copy(result.key, result.key_length),
                            Salt = NativeByteBuffer.Copy(result.salt, result.salt_length)
                        };
                    }
                    finally
                    {
                        NativeMethods.free_pbkdf2_derivation_result(&result);
                    }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        private static byte[] DeriveWithSalt(string password, int iterations, int keyLength, byte[] salt, DeriveWithSaltFn native)
        {
            Check(password, iterations, keyLength);
            ArgumentNullException.ThrowIfNull(salt);
            if (salt.Length < MinSaltLength)
            {
                throw new ArgumentException($"The salt must be at least {MinSaltLength} bytes.", nameof(salt));
            }

            byte[] passwordBytes = PasswordBytes.Encode(password);
            try
            {
                fixed (byte* passwordPtr = passwordBytes)
                fixed (byte* saltPtr = salt)
                {
                    Pbkdf2DerivedKey result = native(passwordPtr, (nuint)passwordBytes.Length, saltPtr, (nuint)salt.Length, (uint)iterations, (nuint)keyLength);
                    CasErrorHandler.ThrowIfError(result.error_code, "PBKDF2 derivation");
                    return NativeByteBuffer.CopyAndFree(result.key, result.length);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        private static void Check(string password, int iterations, int keyLength)
        {
            PasswordBytes.Validate(password, nameof(password));
            if (iterations < MinIterations)
            {
                throw new ArgumentOutOfRangeException(nameof(iterations), iterations, $"The PBKDF2 iteration count must be at least {MinIterations}.");
            }
            if (keyLength < 1 || keyLength > MaxKeyLength)
            {
                throw new ArgumentOutOfRangeException(nameof(keyLength), keyLength, $"The key length must be between 1 and {MaxKeyLength}.");
            }
        }
    }
}
