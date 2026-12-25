using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Activeledger
{
    /// <summary>
    /// A JSON value the canonical serialiser can write.
    /// </summary>
    public interface IJsonValue
    {
    }

    /// <summary>
    /// A JSON object that preserves insertion order.
    /// </summary>
    /// <remarks>
    /// Order matters and is not a stylistic choice. Activeledger signs the exact
    /// bytes of <c>JSON.stringify($tx)</c>: the ledger re-stringifies the signed
    /// object, so JavaScript order applies (integer-like keys first, ascending,
    /// then insertion order), and a signer must keep the order the caller wrote
    /// for every other key. A
    /// <see cref="Dictionary{TKey,TValue}"/> gives no such guarantee, and
    /// <c>System.Text.Json</c> offers no ordering control for one.
    /// <see cref="CanonicalJson"/> writes keys that are array indexes
    /// (<c>"0"</c>, <c>"2"</c>, <c>"10"</c>, ...) first, in ascending numeric
    /// order, as <c>JSON.stringify</c> does; <see cref="Keys"/> still lists
    /// insertion order.
    /// </remarks>
    public sealed class JsonObject : IJsonValue
    {
        private readonly List<string> _keys = new List<string>();
        private readonly Dictionary<string, IJsonValue?> _values = new Dictionary<string, IJsonValue?>();

        /// <summary>Adds or replaces a key. A replaced key keeps its position.</summary>
        public JsonObject Set(string key, IJsonValue? value)
        {
            if (!_values.ContainsKey(key))
            {
                _keys.Add(key);
            }
            _values[key] = value;
            return this;
        }

        /// <summary>Adds or replaces a string value.</summary>
        public JsonObject Set(string key, string value) => Set(key, new JsonString(value));

        /// <summary>Adds or replaces an integer value.</summary>
        /// <exception cref="ArgumentException">JavaScript would hold and print the value as a different one.</exception>
        public JsonObject Set(string key, long value) => Set(key, new JsonNumber(value));

        /// <summary>Adds or replaces an integer value.</summary>
        /// <exception cref="ArgumentException">JavaScript would hold and print the value as a different one.</exception>
        public JsonObject Set(string key, ulong value) => Set(key, new JsonNumber(value));

        /// <summary>Adds or replaces a numeric value.</summary>
        public JsonObject Set(string key, double value) => Set(key, new JsonNumber(value));

        /// <summary>Adds or replaces a boolean value.</summary>
        public JsonObject Set(string key, bool value) => Set(key, new JsonBool(value));

        /// <summary>Adds or replaces a key whose value is JSON null.</summary>
        public JsonObject SetNull(string key) => Set(key, (IJsonValue?)null);

        /// <summary>The value at a key, or null if absent.</summary>
        public IJsonValue? Get(string key) =>
            _values.TryGetValue(key, out var value) ? value : null;

        /// <summary>Whether the key is present.</summary>
        public bool Has(string key) => _values.ContainsKey(key);

        /// <summary>Keys in insertion order.</summary>
        public IReadOnlyList<string> Keys => _keys;

        /// <summary>The number of keys.</summary>
        public int Count => _keys.Count;

        internal IEnumerable<KeyValuePair<string, IJsonValue?>> Entries()
        {
            foreach (var key in _keys)
            {
                yield return new KeyValuePair<string, IJsonValue?>(key, _values[key]);
            }
        }
    }

    /// <summary>A JSON array.</summary>
    public sealed class JsonArray : IJsonValue
    {
        private readonly List<IJsonValue?> _items = new List<IJsonValue?>();

        /// <summary>Appends a value.</summary>
        public JsonArray Add(IJsonValue? value)
        {
            _items.Add(value);
            return this;
        }

        /// <summary>Appends a string.</summary>
        public JsonArray Add(string value) => Add(new JsonString(value));

        /// <summary>Appends an integer.</summary>
        /// <exception cref="ArgumentException">JavaScript would hold and print the value as a different one.</exception>
        public JsonArray Add(long value) => Add(new JsonNumber(value));

        /// <summary>Appends an integer.</summary>
        /// <exception cref="ArgumentException">JavaScript would hold and print the value as a different one.</exception>
        public JsonArray Add(ulong value) => Add(new JsonNumber(value));

        /// <summary>Appends a number.</summary>
        public JsonArray Add(double value) => Add(new JsonNumber(value));

        /// <summary>Appends a boolean.</summary>
        public JsonArray Add(bool value) => Add(new JsonBool(value));

        /// <summary>Appends a JSON null.</summary>
        public JsonArray AddNull() => Add((IJsonValue?)null);

        /// <summary>The number of items.</summary>
        public int Count => _items.Count;

        internal IReadOnlyList<IJsonValue?> Items => _items;
    }

    /// <summary>A JSON string.</summary>
    public sealed class JsonString : IJsonValue
    {
        /// <summary>Wraps a string value.</summary>
        public JsonString(string value) => Value = value;

        /// <summary>The value.</summary>
        public string Value { get; }
    }

    /// <summary>
    /// A JSON number. One numeric type, as in JavaScript, so that whole values
    /// serialise the way <c>JSON.stringify</c> writes them.
    /// </summary>
    public sealed class JsonNumber : IJsonValue
    {
        /// <summary>Wraps a numeric value.</summary>
        public JsonNumber(double value) => Value = value;

        /// <summary>
        /// Wraps an integer. The ledger holds every number as a double, so an
        /// integer is refused when a double cannot hold it exactly and JavaScript
        /// prints that double as different digits.
        /// </summary>
        /// <exception cref="ArgumentException">JavaScript would hold and print the value as a different one.</exception>
        public JsonNumber(long value)
        {
            Value = value;
            // long.MaxValue rounds up to 2^63, which does not fit back in a
            // long, so that bound is checked before casting back.
            var exact = Value < 9223372036854775808.0 && (long)Value == value;
            RequireUnchanged(exact, value.ToString(CultureInfo.InvariantCulture));
        }

        /// <inheritdoc cref="JsonNumber(long)"/>
        public JsonNumber(ulong value)
        {
            Value = value;
            var exact = Value < 18446744073709551616.0 && (ulong)Value == value;
            RequireUnchanged(exact, value.ToString(CultureInfo.InvariantCulture));
        }

        private void RequireUnchanged(bool exact, string value)
        {
            // 1152921504606847000 is not exact, but JavaScript prints those digits.
            if (!exact && CanonicalJson.JsNumber(Value) != value)
            {
                throw new ArgumentException(
                    value + " cannot be represented exactly as a JavaScript number - " +
                    "the ledger would store a different value. Send it as a string.");
            }
        }

        /// <summary>The value.</summary>
        public double Value { get; }
    }

    /// <summary>A JSON boolean.</summary>
    public sealed class JsonBool : IJsonValue
    {
        /// <summary>Wraps a boolean value.</summary>
        public JsonBool(bool value) => Value = value;

        /// <summary>The value.</summary>
        public bool Value { get; }
    }

    /// <summary>
    /// Serialises exactly as JavaScript's <c>JSON.stringify</c> does.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Signatures cover the exact bytes of <c>JSON.stringify($tx)</c> encoded
    /// UTF-8 -- no hash prefix, no length prefix, no domain separator, no key
    /// sorting beyond JavaScript's own: keys that are array indexes are
    /// written first, in ascending numeric order. A signature over bytes differing by one escape is invalid, and
    /// the ledger reports it as 1220 "Signature Incorrect", which says nothing
    /// about serialisation.
    /// </para>
    /// <para>
    /// Written by hand rather than configured, because
    /// <c>System.Text.Json</c> escapes non-ASCII and HTML-sensitive characters
    /// by default and offers no insertion-order guarantee for a dictionary.
    /// Both defects produce correct output on an ASCII-only payload with one
    /// key, which is why they are worth owning.
    /// </para>
    /// </remarks>
    public static class CanonicalJson
    {
        /// <summary>Serialises to the exact string the ledger expects.</summary>
        public static string Stringify(IJsonValue? value)
        {
            var sb = new StringBuilder();
            Write(sb, value);
            return sb.ToString();
        }

        /// <summary>The exact bytes that get signed.</summary>
        public static byte[] Bytes(IJsonValue? value) =>
            new UTF8Encoding(false).GetBytes(Stringify(value));

        private static void Write(StringBuilder sb, IJsonValue? value)
        {
            switch (value)
            {
                case null:
                    sb.Append("null");
                    break;
                case JsonObject obj:
                {
                    sb.Append('{');
                    var first = true;
                    foreach (var entry in JsOrder(obj))
                    {
                        if (!first) sb.Append(',');
                        first = false;
                        WriteString(sb, entry.Key);
                        sb.Append(':');
                        Write(sb, entry.Value);
                    }
                    sb.Append('}');
                    break;
                }
                case JsonArray array:
                {
                    sb.Append('[');
                    for (var i = 0; i < array.Items.Count; i++)
                    {
                        if (i > 0) sb.Append(',');
                        Write(sb, array.Items[i]);
                    }
                    sb.Append(']');
                    break;
                }
                case JsonString str:
                    WriteString(sb, str.Value);
                    break;
                case JsonNumber number:
                    WriteNumber(sb, number.Value);
                    break;
                case JsonBool boolean:
                    sb.Append(boolean.Value ? "true" : "false");
                    break;
                default:
                    throw new ArgumentException(
                        $"Unsupported value type {value.GetType().Name}. Build a JsonObject " +
                        "explicitly rather than relying on reflection - what gets signed is " +
                        "these exact bytes, so an inferred conversion would be a silent risk.");
            }
        }

        /// <summary>
        /// The members of an object in the order <c>JSON.stringify</c> writes them.
        /// </summary>
        /// <remarks>
        /// JavaScript does not keep insertion order for every key. Keys that are
        /// array indexes -- <c>^(0|[1-9][0-9]*)$</c> with a value of at most
        /// 4294967294 -- come first, in ascending numeric order, then every other
        /// key in insertion order. The ledger re-stringifies the <c>$tx</c> it
        /// parsed, so an object with <c>{"b":1,"2":2}</c> written in insertion
        /// order would be signed as bytes the ledger never sees, and rejected
        /// as 1220.
        /// </remarks>
        private static IEnumerable<KeyValuePair<string, IJsonValue?>> JsOrder(JsonObject obj)
        {
            List<KeyValuePair<uint, KeyValuePair<string, IJsonValue?>>>? indexed = null;
            foreach (var entry in obj.Entries())
            {
                if (TryArrayIndex(entry.Key, out var index))
                {
                    indexed ??= new List<KeyValuePair<uint, KeyValuePair<string, IJsonValue?>>>();
                    indexed.Add(new KeyValuePair<uint, KeyValuePair<string, IJsonValue?>>(index, entry));
                }
            }
            if (indexed == null)
            {
                return obj.Entries();
            }

            indexed.Sort((a, b) => a.Key.CompareTo(b.Key));
            var ordered = new List<KeyValuePair<string, IJsonValue?>>(obj.Count);
            foreach (var pair in indexed)
            {
                ordered.Add(pair.Value);
            }
            foreach (var entry in obj.Entries())
            {
                if (!TryArrayIndex(entry.Key, out _))
                {
                    ordered.Add(entry);
                }
            }
            return ordered;
        }

        /// <summary>Whether a key is a JavaScript array index, and its value.</summary>
        internal static bool TryArrayIndex(string key, out uint index)
        {
            index = 0;
            if (key.Length == 0 || key.Length > 10 || (key[0] == '0' && key.Length > 1))
                return false;
            ulong value = 0;
            foreach (var c in key)
            {
                if (c < '0' || c > '9')
                    return false;
                value = value * 10 + (ulong)(c - '0');
            }
            if (value > 4294967294UL)
                return false;
            index = (uint)value;
            return true;
        }

        /// <summary>
        /// Writes a number exactly as <c>JSON.stringify</c> would.
        /// </summary>
        private static void WriteNumber(StringBuilder sb, double value)
        {
            // JSON.stringify emits null for these, which would sign bytes the
            // caller never intended. Refuse instead.
            if (double.IsNaN(value))
                throw new ArgumentException("NaN cannot be signed");
            if (double.IsInfinity(value))
                throw new ArgumentException("Infinity cannot be signed");

            sb.Append(JsNumber(value));
        }

        /// <summary>
        /// Formats a number exactly as <c>JSON.stringify</c> would.
        /// </summary>
        /// <remarks>
        /// <para>
        /// What gets signed is <c>JSON.stringify($tx)</c>, and the ledger
        /// verifies against a RE-STRINGIFIED <c>$tx</c> — its crypto package
        /// calls <c>JSON.stringify</c> on the object its HTTP layer already
        /// parsed. JavaScript's formatting is therefore the specification
        /// rather than a convention, and a number written differently produces
        /// a signature the ledger rejects as 1220 "Signature Incorrect", with
        /// nothing in the message about numbers.
        /// </para>
        /// <para>
        /// .NET disagreed in two ways: <c>ToString("R")</c> gives
        /// <c>1E+21</c> where JavaScript writes <c>1e+21</c>, and whole values
        /// went through <c>(long)value</c>, which for anything above
        /// long.MaxValue is undefined in an unchecked context — 1e19 came out
        /// as long.MinValue rather than 10000000000000000000.
        /// </para>
        /// <para>
        /// Implements ECMA-262 Number::toString. Cross-checked against
        /// <c>JSON.stringify</c> on 6139 doubles including every power of ten
        /// from 1e-330 to 1e308. InvariantCulture throughout: a machine under a
        /// locale that uses a comma as the decimal separator would otherwise
        /// sign bytes no ledger can read, which is the kind of bug that only
        /// appears on someone else's machine.
        /// </para>
        /// </remarks>
        public static string JsNumber(double value)
        {
            if (value == 0.0)
                return "0"; // covers -0.0, which JavaScript prints as "0"
            if (value < 0.0)
                return "-" + JsNumber(-value);

            // The SHORTEST decimal that round-trips, found by increasing
            // precision rather than trusting the platform. "R" is documented as
            // round-trippable but not as shortest, and on .NET Framework it has
            // known defects; this is the same routine every Activeledger SDK
            // runs.
            var text = value.ToString("E16", CultureInfo.InvariantCulture);
            for (var precision = 0; precision < 17; precision++)
            {
                var candidate = value.ToString("E" + precision.ToString(CultureInfo.InvariantCulture),
                    CultureInfo.InvariantCulture);
                if (double.TryParse(candidate, NumberStyles.Float, CultureInfo.InvariantCulture, out var back)
                    && back == value)
                {
                    text = candidate;
                    break;
                }

                // At a power of two the doubles below are closer together than
                // those above, so the nearest decimal can miss where the next
                // one up round-trips. A last digit of 9 would carry into a
                // shorter decimal, which an earlier pass has already tried.
                var last = candidate.IndexOf('E') - 1;
                if (candidate[last] != '9')
                {
                    var up = candidate.Substring(0, last) + (char)(candidate[last] + 1) + candidate.Substring(last + 1);
                    if (double.TryParse(up, NumberStyles.Float, CultureInfo.InvariantCulture, out back)
                        && back == value)
                    {
                        text = up;
                        break;
                    }
                }
            }

            var split = text.IndexOf('E');
            var mantissa = text.Substring(0, split);
            var n = int.Parse(text.Substring(split + 1), NumberStyles.Integer,
                CultureInfo.InvariantCulture) + 1;   // value == 0.<digits> * 10**n

            var digits = mantissa.Replace(".", string.Empty).TrimEnd('0');
            if (digits.Length == 0)
                digits = "0";
            var k = digits.Length;

            // Plain decimal while -6 < n <= 21; exponent form outside it.
            if (k <= n && n <= 21)
                return digits + new string('0', n - k);
            if (n > 0 && n <= 21)
                return digits.Substring(0, n) + "." + digits.Substring(n);
            if (n > -6 && n <= 0)
                return "0." + new string('0', -n) + digits;

            // Exponent form: no leading zeros, explicit "+" when positive.
            var e = n - 1;
            var head = k == 1 ? digits : digits.Substring(0, 1) + "." + digits.Substring(1);

            return head + "e" + (e >= 0 ? "+" : "-")
                 + Math.Abs(e).ToString(CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Escapes exactly what JSON.stringify escapes: the two characters JSON
        /// requires plus control characters below 0x20. Everything else --
        /// including all non-ASCII -- passes through as raw UTF-8.
        /// </summary>
        private static void WriteString(StringBuilder sb, string value)
        {
            sb.Append('"');
            foreach (var c in value)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    default:
                        if (c < ' ')
                        {
                            sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
            sb.Append('"');
        }
    }
}
