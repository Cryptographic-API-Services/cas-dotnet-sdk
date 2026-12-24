using CasCoreLib;
using CasDotnetSdk.Asymmetric.Types;
using CasDotnetSdk.Helpers;
using System;

namespace CasDotnetSdk.Asymmetric
{
    /// <summary>
    /// Shared marshalling for the ECDSA and ECDH wrappers.
    /// </summary>
    internal static unsafe class EllipticCurveNative
    {
        internal delegate EcKeyPairResult GenerateFn(uint curve);

        internal static void CheckCurve(EllipticCurve curve)
        {
            if (!Enum.IsDefined(curve))
            {
                throw new ArgumentOutOfRangeException(nameof(curve), curve, "Unknown elliptic curve.");
            }
        }

        internal static EllipticCurveKeyPair Generate(EllipticCurve curve, GenerateFn native, string operation)
        {
            CheckCurve(curve);
            EcKeyPairResult result = native((uint)curve);
            try
            {
                CasErrorHandler.ThrowIfError(result.error_code, operation);
                return new EllipticCurveKeyPair
                {
                    PrivateKey = NativeString.Read(result.private_key),
                    PublicKey = NativeString.Read(result.public_key)
                };
            }
            finally
            {
                NativeMethods.free_ec_key_pair_result(&result);
            }
        }
    }
}
