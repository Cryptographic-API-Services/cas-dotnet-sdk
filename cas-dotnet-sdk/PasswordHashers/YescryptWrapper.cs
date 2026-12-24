using CasCoreLib;
using CasDotnetSdk.Helpers;
using System;
using System.Security.Cryptography;

namespace CasDotnetSdk.PasswordHashers
{
    /// <summary>
    /// yescrypt, the password hash in <c>/etc/shadow</c> on current Debian, Fedora and Arch. Hashes are
    /// <c>$y$</c> strings that hold the salt and the parameters, so they also verify on those systems.
    /// </summary>
    public unsafe class YescryptWrapper : IPasswordHasherBase
    {
        /// <summary>The smallest <c>cpuCost</c> (log2 N) accepted.</summary>
        public const int MinCpuCost = 10;
        /// <summary>The largest <c>cpuCost</c> (log2 N) accepted.</summary>
        public const int MaxCpuCost = 20;
        /// <summary>The smallest <c>blockSize</c> (r) accepted.</summary>
        public const int MinBlockSize = 1;
        /// <summary>The largest <c>blockSize</c> (r) accepted.</summary>
        public const int MaxBlockSize = 32;
        /// <summary>The smallest <c>parallelism</c> (p) accepted.</summary>
        public const int MinParallelism = 1;
        /// <summary>The largest <c>parallelism</c> (p) accepted.</summary>
        public const int MaxParallelism = 16;

        /// <summary>
        /// A wrapper class that uses the yescrypt algorithm to hash passwords.
        /// </summary>
        public YescryptWrapper()
        {
        }

        /// <summary>
        /// Hashes a password using the yescrypt algorithm with the default parameters (N = 4096, r = 32, p = 1: 16 MiB, as <c>mkpasswd -m yescrypt</c>). The whole UTF-8 encoding
        /// of the password is hashed, including any <c>'\0'</c>.
        /// </summary>
        /// <exception cref="ArgumentNullException"><paramref name="passToHash"/> is null.</exception>
        /// <exception cref="ArgumentException"><paramref name="passToHash"/> is empty.</exception>
        public string HashPassword(string passToHash)
        {
            PasswordBytes.Validate(passToHash, nameof(passToHash));

            byte[] passwordBytes = PasswordBytes.Encode(passToHash);
            try
            {
                fixed (byte* passPtr = passwordBytes)
                {
                    CasStringResult hashResult = NativeMethods.yescrypt_hash_bytes(passPtr, (nuint)passwordBytes.Length);
                    CasErrorHandler.ThrowIfError(hashResult.error_code, "yescrypt hash");
                    return NativeString.ReadAndFree(hashResult.value);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        /// <summary>
        /// Hashes a password using the yescrypt algorithm with specified parameters. Memory use is about
        /// 128 * blockSize * 2^cpuCost bytes. The whole UTF-8 encoding of the password is hashed, including any <c>'\0'</c>.
        /// </summary>
        /// <param name="passToHash">The password to hash. Must not be null or empty.</param>
        /// <param name="cpuCost">CPU/memory cost as log2(N); 12 (the default) means N = 4096. From 10 to 20.</param>
        /// <param name="blockSize">Block size (r). Default 32, from 1 to 32.</param>
        /// <param name="parallelism">Parallelization (p). Default 1, from 1 to 16.</param>
        /// <exception cref="ArgumentNullException"><paramref name="passToHash"/> is null.</exception>
        /// <exception cref="ArgumentException"><paramref name="passToHash"/> is empty.</exception>
        /// <exception cref="ArgumentOutOfRangeException">A cost parameter is outside its range.</exception>
        public string HashPasswordWithParameters(string passToHash, int cpuCost = 12, int blockSize = 32, int parallelism = 1)
        {
            PasswordBytes.Validate(passToHash, nameof(passToHash));
            if (cpuCost < MinCpuCost || cpuCost > MaxCpuCost)
            {
                throw new ArgumentOutOfRangeException(nameof(cpuCost), cpuCost, $"The yescrypt CPU cost (log2 N) must be between {MinCpuCost} and {MaxCpuCost}.");
            }
            if (blockSize < MinBlockSize || blockSize > MaxBlockSize)
            {
                throw new ArgumentOutOfRangeException(nameof(blockSize), blockSize, $"The yescrypt block size must be between {MinBlockSize} and {MaxBlockSize}.");
            }
            if (parallelism < MinParallelism || parallelism > MaxParallelism)
            {
                throw new ArgumentOutOfRangeException(nameof(parallelism), parallelism, $"The yescrypt parallelism must be between {MinParallelism} and {MaxParallelism}.");
            }

            byte[] passwordBytes = PasswordBytes.Encode(passToHash);
            try
            {
                fixed (byte* passPtr = passwordBytes)
                {
                    CasStringResult hashResult = NativeMethods.yescrypt_hash_with_parameters_bytes(passPtr, (nuint)passwordBytes.Length, checked((byte)cpuCost), checked((uint)blockSize), checked((uint)parallelism));
                    CasErrorHandler.ThrowIfError(hashResult.error_code, "yescrypt hash");
                    return NativeString.ReadAndFree(hashResult.value);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        /// <summary>
        /// Verifies an unhashed password against a hashed password using the yescrypt algorithm.
        /// </summary>
        /// <exception cref="ArgumentNullException">An argument is null.</exception>
        /// <exception cref="ArgumentException">An argument is empty.</exception>
        /// <exception cref="CasException">The hash can't be parsed, or its cost parameters exceed the limits above.</exception>
        public bool Verify(string hashedPassword, string password)
        {
            if (hashedPassword == null)
            {
                throw new ArgumentNullException(nameof(hashedPassword));
            }
            if (hashedPassword.Length == 0)
            {
                throw new ArgumentException("The hashed password must not be empty.", nameof(hashedPassword));
            }
            PasswordBytes.Validate(password, nameof(password));

            byte[] passwordBytes = PasswordBytes.Encode(password);
            try
            {
                fixed (byte* hashPtr = NativeString.ToCString(hashedPassword))
                fixed (byte* passPtr = passwordBytes)
                {
                    CasVerifyResult result = NativeMethods.yescrypt_verify_bytes(hashPtr, passPtr, (nuint)passwordBytes.Length);
                    CasErrorHandler.ThrowIfError(result.error_code, "yescrypt verify");
                    return result.is_valid;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }
    }
}
