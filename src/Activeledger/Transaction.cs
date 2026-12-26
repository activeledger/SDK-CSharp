using System;
using System.Collections.Generic;
using System.Globalization;

namespace Activeledger
{
    /// <summary>
    /// A signed transaction, ready to submit.
    /// </summary>
    /// <remarks>
    /// <see cref="Body"/> is the <c>$tx</c> object. <see cref="Sigs"/> maps a
    /// signer label to a base64 signature over the canonical bytes of Body and
    /// NOTHING ELSE -- not the envelope, not a hash of it, not a
    /// length-prefixed form.
    /// </remarks>
    public sealed class Transaction
    {
        private readonly List<string> _sigOrder;

        internal Transaction(JsonObject body, Dictionary<string, string> sigs,
            List<string> sigOrder, bool selfSign, string? territoriality = null)
        {
            Body = body;
            Sigs = sigs;
            _sigOrder = sigOrder;
            SelfSign = selfSign;
            Territoriality = territoriality;
        }

        /// <summary>The <c>$tx</c> object. These are the bytes that get signed.</summary>
        public JsonObject Body { get; }

        /// <summary>Base64 signatures, keyed by input stream id (or <c>$i</c> label when onboarding).</summary>
        public IReadOnlyDictionary<string, string> Sigs { get; }

        /// <summary>Whether the envelope carries <c>$selfsign</c>.</summary>
        public bool SelfSign { get; }

        /// <summary>
        /// The node reference sent as <c>$territoriality</c>, or null. It is on
        /// the envelope, not in <c>$tx</c>, so it is not signed.
        /// </summary>
        public string? Territoriality { get; }

        /// <summary>The full envelope, as submitted.</summary>
        public JsonObject Envelope()
        {
            var envelope = new JsonObject().Set("$tx", Body);
            if (SelfSign)
            {
                envelope.Set("$selfsign", true);
            }
            var sigs = new JsonObject();
            foreach (var label in _sigOrder)
            {
                sigs.Set(label, Sigs[label]);
            }
            envelope.Set("$sigs", sigs);
            if (!string.IsNullOrEmpty(Territoriality))
            {
                envelope.Set("$territoriality", Territoriality!);
            }
            return envelope;
        }

        /// <summary>The envelope serialised for submission.</summary>
        public string ToJson() => CanonicalJson.Stringify(Envelope());

        /// <summary>
        /// The exact bytes that were signed. The fastest way to diagnose a 1220.
        /// </summary>
        public byte[] SignedBytes() => CanonicalJson.Bytes(Body);

        /// <summary>
        /// Builds the onboarding transaction for a new identity.
        /// </summary>
        /// <remarks>
        /// Two things here are the most common first failure in any port, so
        /// they happen in one place rather than being left to a caller:
        /// <c>$selfsign</c> is true and <c>$sigs</c> is keyed by the <c>$i</c>
        /// LABEL rather than a stream id (there is no stream yet); and
        /// <c>type</c> is always present, because the ledger defaults a missing
        /// one to <c>rsa</c> and then attempts RSA verification against a
        /// base64 post-quantum blob.
        /// </remarks>
        public static Transaction Onboard(ISigner signer, string label = "identity")
        {
            var body = new JsonObject()
                .Set("$namespace", "default")
                .Set("$contract", "onboard")
                .Set("$i", new JsonObject().Set(label, new JsonObject()
                    .Set("type", signer.KeyType.ToWire())
                    .Set("publicKey", signer.PublicKey)))
                .Set("$o", new JsonObject());

            var signature = Convert.ToBase64String(signer.Sign(CanonicalJson.Bytes(body)));
            return new Transaction(
                body,
                new Dictionary<string, string> { [label] = signature },
                new List<string> { label },
                selfSign: true);
        }

        /// <summary>Starts building an ordinary transaction.</summary>
        public static TransactionBuilder Builder() => new TransactionBuilder();
    }

    /// <summary>
    /// Builds an ordinary transaction.
    /// </summary>
    /// <remarks>
    /// Insertion order is preserved throughout, because the signature covers
    /// the order actually written. The ledger re-stringifies the signed
    /// object, so JavaScript order applies: integer-like keys first,
    /// ascending, then insertion order.
    /// </remarks>
    public sealed class TransactionBuilder
    {
        private string? _namespace;
        private string? _contract;
        private string? _entry;
        private string? _expire;
        private bool _leader;
        private string? _territoriality;
        private readonly JsonObject _inputs = new JsonObject();
        private readonly JsonObject _outputs = new JsonObject();
        private readonly JsonObject _readonly = new JsonObject();
        private readonly Dictionary<string, ISigner> _signers = new Dictionary<string, ISigner>();
        private readonly List<string> _signOrder = new List<string>();

        /// <summary>Sets <c>$namespace</c>. Required.</summary>
        public TransactionBuilder Namespace(string value) { _namespace = value; return this; }

        /// <summary>Sets <c>$contract</c>. Required.</summary>
        public TransactionBuilder Contract(string value) { _contract = value; return this; }

        /// <summary>Sets <c>$entry</c>, the contract entry point. Omitted when not set.</summary>
        public TransactionBuilder Entry(string value) { _entry = value; return this; }

        /// <summary>Adds an input stream, its signing key and any payload fields.</summary>
        public TransactionBuilder Input(string streamId, ISigner signer, JsonObject? payload = null)
        {
            _inputs.Set(streamId, payload ?? new JsonObject());
            if (!_signers.ContainsKey(streamId))
            {
                _signOrder.Add(streamId);
            }
            _signers[streamId] = signer;
            return this;
        }

        /// <summary>Adds an output stream and any payload fields.</summary>
        public TransactionBuilder Output(string streamId, JsonObject? payload = null)
        {
            _outputs.Set(streamId, payload ?? new JsonObject());
            return this;
        }

        /// <summary>
        /// Sets <c>$expire</c>: after this time, nodes refuse the transaction.
        /// </summary>
        /// <remarks>
        /// Setting it also stops the same signed transaction being accepted
        /// twice: a repeat is refused with <c>Transaction Exists</c> rather
        /// than run again. Set it on anything you might retry. Written as
        /// ISO 8601 UTC with milliseconds, the form JavaScript's
        /// <c>toISOString</c> gives.
        /// </remarks>
        public TransactionBuilder Expire(DateTimeOffset when)
        {
            _expire = when.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
            return this;
        }

        /// <summary>
        /// Sets <c>$leader</c>: asks for leader mode, where the node that owns
        /// the stream commits as soon as its own vote is yes. It is signed.
        /// Omitted when false.
        /// </summary>
        /// <remarks>
        /// Only applies when the transaction writes streams owned by one node
        /// and the contract accepts it; otherwise it runs as a normal
        /// transaction. Cannot be combined with <see cref="Territoriality"/>.
        /// </remarks>
        public TransactionBuilder Leader(bool on = true) { _leader = on; return this; }

        /// <summary>
        /// Sets <c>$territoriality</c> on the envelope: the node that must
        /// write first. It is not signed. Cannot be combined with
        /// <see cref="Leader"/>, which the node refuses. An empty string counts
        /// as not set and is not sent, as the node treats it.
        /// </summary>
        public TransactionBuilder Territoriality(string node) { _territoriality = node; return this; }

        /// <summary>
        /// Adds a stream to <c>$r</c>, the read-only set.
        /// </summary>
        /// <remarks>
        /// The contract receives the named streams and can hand values back
        /// with <c>returnToRemote</c>, which arrive in
        /// <see cref="LedgerResponse.Responses"/>. To read a stream's stored
        /// state without a transaction, a node also serves
        /// <c>POST /a/stream</c> and <c>GET /a/status</c> on its API port;
        /// see the Activeledger API guide.
        /// </remarks>
        public TransactionBuilder ReadOnly(string label, string streamId)
        {
            _readonly.Set(label, streamId);
            return this;
        }

        /// <summary>
        /// Signs and returns the transaction. Throws if namespace, contract or
        /// any input is missing, or a <c>$stream</c> in <c>$i</c> or <c>$o</c>
        /// is not a string.
        /// </summary>
        public Transaction Build()
        {
            if (string.IsNullOrEmpty(_namespace))
                throw new InvalidOperationException("namespace is required");
            if (string.IsNullOrEmpty(_contract))
                throw new InvalidOperationException("contract is required");
            if (_signers.Count == 0)
                throw new InvalidOperationException("at least one input with a signing key is required");
            RequireStringStreams("$i", _inputs);
            RequireStringStreams("$o", _outputs);
            // The node tests $territoriality for truthiness, so an empty
            // string is not territorial and does not conflict with leader.
            if (_leader && !string.IsNullOrEmpty(_territoriality))
                throw new InvalidOperationException("leader mode and territoriality cannot be combined; the node refuses both");

            var body = new JsonObject();
            if (!string.IsNullOrEmpty(_entry))
            {
                body.Set("$entry", _entry!);
            }
            body.Set("$namespace", _namespace!).Set("$contract", _contract!).Set("$i", _inputs);
            if (_outputs.Count > 0) body.Set("$o", _outputs);
            if (_readonly.Count > 0) body.Set("$r", _readonly);
            if (_expire != null) body.Set("$expire", _expire);
            if (_leader) body.Set("$leader", true);

            var message = CanonicalJson.Bytes(body);
            var sigs = new Dictionary<string, string>();
            foreach (var label in _signOrder)
            {
                sigs[label] = Convert.ToBase64String(_signers[label].Sign(message));
            }
            return new Transaction(body, sigs, _signOrder, selfSign: false, _territoriality);
        }

        private static void RequireStringStreams(string section, JsonObject streams)
        {
            foreach (var entry in streams.Entries())
            {
                // The node treats a null $stream as not set.
                if (entry.Value is JsonObject payload && payload.Get("$stream") is { } stream &&
                    !(stream is JsonString))
                {
                    throw new InvalidOperationException($"$stream in {section} \"{entry.Key}\" must be a string");
                }
            }
        }
    }
}
