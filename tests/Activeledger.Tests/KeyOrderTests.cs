using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Activeledger;
using Xunit;

namespace Activeledger.Tests
{
    /// <summary>
    /// Object key order, against the published vectors.
    ///
    /// JSON.stringify writes keys that are array indexes first, in ascending
    /// numeric order, then the rest in insertion order. The ledger verifies
    /// against a re-stringified $tx, so a port that keeps plain insertion
    /// order signs bytes the ledger never sees whenever an object has an
    /// integer-like key after another key.
    /// </summary>
    public class KeyOrderTests
    {
        private static readonly JsonDocument Doc = JsonDocument.Parse(
            File.ReadAllText(Path.Combine("testdata", "key-order-vectors.json")));

        public static IEnumerable<object[]> Vectors =>
            Doc.RootElement.GetProperty("vectors").EnumerateArray()
                .Select(v => new object[]
                {
                    v.GetProperty("name").GetString()!,
                    v.GetProperty("input").GetRawText(),
                    v.GetProperty("expected").GetString()!,
                });

        /// <summary>
        /// Reads the vector input form: an object is {"object": [[key, value], ...]}
        /// in insertion order, an array is {"array": [...]}.
        /// </summary>
        private static IJsonValue? FromVector(JsonElement e)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.Object when e.TryGetProperty("object", out var pairs):
                {
                    var obj = new JsonObject();
                    foreach (var pair in pairs.EnumerateArray())
                    {
                        obj.Set(pair[0].GetString()!, FromVector(pair[1]));
                    }
                    return obj;
                }
                case JsonValueKind.Object when e.TryGetProperty("array", out var items):
                {
                    var array = new JsonArray();
                    foreach (var item in items.EnumerateArray())
                    {
                        array.Add(FromVector(item));
                    }
                    return array;
                }
                case JsonValueKind.String: return new JsonString(e.GetString()!);
                case JsonValueKind.Number: return new JsonNumber(e.GetDouble());
                case JsonValueKind.True: return new JsonBool(true);
                case JsonValueKind.False: return new JsonBool(false);
                case JsonValueKind.Null: return null;
                default: throw new ArgumentException($"unexpected vector input {e}");
            }
        }

        [Fact]
        public void TheVectorFileIsNotEmpty()
        {
            Assert.NotEmpty(Vectors);
        }

        [Theory]
        [MemberData(nameof(Vectors))]
        public void KeyOrderMatchesTheReference(string name, string input, string expected)
        {
            using var doc = JsonDocument.Parse(input);
            Assert.True(expected == CanonicalJson.Stringify(FromVector(doc.RootElement)), name);
        }

        [Fact]
        public void IntegerKeysInAPayloadAreSignedInTheLedgersOrder()
        {
            var tx = Transaction.Builder()
                .Namespace("default").Contract("c")
                .Input("sid", KeyPair.Generate(KeyType.MlDsa65),
                    new JsonObject().Set("b", 1L).Set("2", 2L))
                .Build();

            Assert.Contains("\"sid\":{\"2\":2,\"b\":1}", CanonicalJson.Stringify(tx.Body));
        }

        [Fact]
        public void KeysStillListInsertionOrder()
        {
            var obj = new JsonObject().Set("b", 1L).Set("2", 2L);
            Assert.Equal(new[] { "b", "2" }, obj.Keys);
        }
    }
}
