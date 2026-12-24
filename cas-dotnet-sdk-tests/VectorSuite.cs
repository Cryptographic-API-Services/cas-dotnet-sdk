using System.Text.Json;
using CasDotnetSdk.Helpers;
using CasDotnetSdkTests.Nist;
using CasDotnetSdkTests.PQC;
using Xunit;

namespace CasDotnetSdkTests
{
    /// <summary>
    /// Runs every vector of a NIST or Wycheproof file through one check, and pins how many run and
    /// how many are skipped, so a filter can't silently drop vectors.
    /// </summary>
    internal static class VectorSuite
    {
        /// <summary>Returned by a check for a vector the SDK's public API can't express.</summary>
        public const string Skip = "\0skip";

        /// <summary>
        /// Runs a Wycheproof file. The check gets the group and the test, and returns null when the
        /// vector passes, <see cref="Skip"/>, or what went wrong.
        /// </summary>
        public static void Wycheproof(string file, int expectedRun, int expectedSkipped, Func<JsonElement, JsonElement, string?> check)
        {
            var vectors =
                from g in PqcVectorData.Load(file).GetProperty("testGroups").EnumerateArray()
                from t in g.GetProperty("tests").EnumerateArray()
                select (g, t);
            Run(file, vectors, expectedRun, expectedSkipped, v => $"tcId={v.t.GetProperty("tcId").GetInt32()} ({v.t.GetProperty("comment").GetString()})", v => check(v.g, v.t));
        }

        /// <summary>Runs a NIST ACVP file. The check returns what <see cref="Wycheproof"/>'s does.</summary>
        public static void Acvp(string directory, string algorithm, string? mode, int expectedRun, int expectedSkipped, Func<AcvpFile.Case, string?> check)
        {
            Run(directory, AcvpFile.Load(directory, algorithm, mode), expectedRun, expectedSkipped, c => $"tcId={c.TcId}", check);
        }

        /// <summary>
        /// Whether the call accepts its input: true only if it returns true. Malformed input may be
        /// refused with an exception instead; both count as a rejection. Other exceptions propagate.
        /// </summary>
        public static bool Accepts(Func<bool> call)
        {
            try
            {
                return call();
            }
            catch (Exception ex) when (ex is CasException || ex is ArgumentException)
            {
                return false;
            }
        }

        public static byte[] Hex(this JsonElement test, string name) => PqcVectorData.Hex(test.GetProperty(name).GetString()!);

        public static string Text(this JsonElement test, string name) => test.GetProperty(name).GetString()!;

        public static int Number(this JsonElement test, string name) => test.GetProperty(name).GetInt32();

        private static void Run<T>(string source, IEnumerable<T> vectors, int expectedRun, int expectedSkipped, Func<T, string> describe, Func<T, string?> check)
        {
            int run = 0;
            int skipped = 0;
            var failures = new List<string>();
            foreach (T vector in vectors)
            {
                string? outcome;
                try
                {
                    outcome = check(vector);
                }
                catch (Exception ex)
                {
                    outcome = $"threw {ex.GetType().Name}: {ex.Message}";
                }
                if (outcome == Skip)
                {
                    skipped++;
                    continue;
                }
                run++;
                if (outcome != null)
                {
                    failures.Add($"{describe(vector)}: {outcome}");
                }
            }
            Assert.True(failures.Count == 0, $"{source}: {failures.Count}/{run} vectors failed: {string.Join("; ", failures.Take(20))}");
            NistVectors.AssertCounts(source, expectedRun, expectedSkipped, run, skipped);
        }
    }
}
