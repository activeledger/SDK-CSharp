using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Activeledger
{
    /// <summary>The ledger's reply to a submitted transaction.</summary>
    public sealed class LedgerResponse
    {
        private readonly JsonDocument? _doc;

        internal LedgerResponse(string raw, int statusCode = 200)
        {
            Raw = raw;
            StatusCode = statusCode;
            try
            {
                _doc = string.IsNullOrWhiteSpace(raw) ? null : JsonDocument.Parse(raw);
            }
            catch (JsonException)
            {
                _doc = null;
            }
        }

        /// <summary>The response body exactly as the node sent it.</summary>
        public string Raw { get; }

        /// <summary>The HTTP status code the node answered with.</summary>
        public int StatusCode { get; }

        private JsonElement? Root =>
            _doc is not null && _doc.RootElement.ValueKind == JsonValueKind.Object ? _doc.RootElement : null;

        /// <summary>
        /// Errors the network reported.
        /// </summary>
        /// <remarks>
        /// Non-empty means the transaction did NOT commit, even though the HTTP
        /// status was 200. The ledger answers 200 for a rejected transaction,
        /// so treating HTTP success as ledger success is wrong -- and wrong in
        /// a way that looks fine until something important silently did not
        /// happen.
        /// </remarks>
        public IReadOnlyList<string> Errors
        {
            get
            {
                var result = new List<string>();
                if (StatusCode < 200 || StatusCode > 299)
                {
                    result.Add($"HTTP status {StatusCode}");
                }
                if (Root is not { } root)
                {
                    result.Add("the response body was not a JSON object");
                    return result;
                }
                if (!root.TryGetProperty("$summary", out var summary) ||
                    summary.ValueKind != JsonValueKind.Object)
                {
                    result.Add("the response had no $summary object");
                    return result;
                }
                if (summary.TryGetProperty("errors", out var errors) &&
                    errors.ValueKind == JsonValueKind.Array)
                {
                    foreach (var error in errors.EnumerateArray())
                    {
                        result.Add(error.ToString());
                    }
                }
                return result;
            }
        }

        /// <summary>
        /// True when <see cref="Errors"/> is empty: the HTTP status was 2xx, the body
        /// was a JSON object with a <c>$summary</c> object, and the ledger reported no errors.
        /// </summary>
        public bool Committed => Errors.Count == 0;

        /// <summary>Stream ids this transaction created.</summary>
        public IReadOnlyList<string> NewStreams
        {
            get
            {
                var result = new List<string>();
                if (Root is not { } root) return result;
                if (root.TryGetProperty("$streams", out var streams) &&
                    streams.ValueKind == JsonValueKind.Object &&
                    streams.TryGetProperty("new", out var created) &&
                    created.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in created.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.Object &&
                            item.TryGetProperty("id", out var id) &&
                            id.ValueKind == JsonValueKind.String && id.GetString() is { } value)
                        {
                            result.Add(value);
                        }
                    }
                }
                return result;
            }
        }

        /// <summary>Values contracts handed back with <c>returnToRemote</c>.</summary>
        public IReadOnlyList<JsonElement> Responses
        {
            get
            {
                var result = new List<JsonElement>();
                if (Root is not { } root) return result;
                if (root.TryGetProperty("$responses", out var responses) &&
                    responses.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in responses.EnumerateArray())
                    {
                        result.Add(item.Clone());
                    }
                }
                return result;
            }
        }

        /// <summary>The raw body.</summary>
        public override string ToString() => Raw;
    }

    /// <summary>An onboarded identity: its stream id and the key controlling it.</summary>
    public sealed class Identity
    {
        internal Identity(string streamId, ISigner signer)
        {
            StreamId = streamId;
            Signer = signer;
        }

        /// <summary>The identity's stream id on the ledger.</summary>
        public string StreamId { get; }

        /// <summary>The key controlling this identity.</summary>
        public ISigner Signer { get; }

        /// <summary>A short description, with the stream id truncated.</summary>
        public override string ToString() =>
            $"Identity({StreamId.Substring(0, Math.Min(12, StreamId.Length))}..., {Signer.KeyType.ToWire()})";
    }

    /// <summary>One server-sent event.</summary>
    /// <remarks>
    /// Deprecated. ActiveCore is deprecated and no longer serves events. A node
    /// serves contract events from its own storage service, which must never
    /// be reachable beyond the node's host, so a client has nothing it should
    /// connect to. Run your own server-sent events listener on the node's host
    /// instead. This will be removed in the next major version.
    /// </remarks>
    [Obsolete("Events are served on the node's host only; ActiveCore is deprecated. Run your own server-sent events listener on the node's host. Removed in the next major version.")]
    public sealed class LedgerEvent
    {
        internal LedgerEvent(string? name, string data, string? id)
        {
            Name = name;
            Data = data;
            Id = id;
        }

        /// <summary>The <c>event:</c> field, or null when unnamed.</summary>
        public string? Name { get; }

        /// <summary>The <c>data:</c> payload. Multiple data lines join with newlines.</summary>
        public string Data { get; }

        /// <summary>The <c>id:</c> field, or null when absent.</summary>
        public string? Id { get; }
    }

    /// <summary>A connection to one Activeledger node.</summary>
    public sealed class ActiveledgerClient : IDisposable
    {
        /// <summary>The largest reply body accepted, in bytes (32 MiB).</summary>
        private const long MaxReplyBytes = 32L * 1024 * 1024;

        private readonly HttpClient _http;
        private readonly bool _ownsHttp;

        /// <summary>
        /// Connects to a node, and optionally to an Activecore instance.
        /// </summary>
        /// <param name="baseUrl">
        /// The node's transaction URL, for example <c>http://localhost:5260</c>.
        /// </param>
        /// <param name="http">
        /// An HttpClient to use. When supplied it is the caller's to dispose,
        /// which is what lets it be shared or configured with a proxy, a
        /// timeout or client certificates. Turn off <c>AllowAutoRedirect</c> on
        /// its handler, as the client created here does: a redirect setting
        /// cannot be changed from outside the handler.
        /// </param>
        /// <param name="coreUrl">
        /// The Activecore URL, which serves the event streams. This is a
        /// SEPARATE service on its own port, not a path on the node: a node
        /// answers 403 for every event route, so defaulting it to
        /// <paramref name="baseUrl"/> would turn a missing Activecore into a
        /// puzzling permissions error. Leave it unset unless subscribing.
        /// </param>
        public ActiveledgerClient(string baseUrl, HttpClient? http = null, string? coreUrl = null)
        {
            BaseUrl = baseUrl.TrimEnd('/');
#pragma warning disable CS0618 // CoreUrl is deprecated, but still set until it is removed
            CoreUrl = coreUrl?.TrimEnd('/');
#pragma warning restore CS0618
            _ownsHttp = http is null;
            _http = http ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(30) };
        }

        /// <summary>The node URL, without a trailing slash.</summary>
        public string BaseUrl { get; }

        /// <summary>The Activecore URL, without a trailing slash, or null if not configured.</summary>
        /// <remarks>Deprecated, with <see cref="SubscribeAsync"/>.</remarks>
        [Obsolete("Events are served on the node's host only; ActiveCore is deprecated. Run your own server-sent events listener on the node's host. Removed in the next major version.")]
        public string? CoreUrl { get; }

        /// <summary>Submits a signed transaction.</summary>
        public Task<LedgerResponse> SubmitAsync(Transaction transaction, CancellationToken cancellationToken = default) =>
            SubmitRawAsync(transaction.ToJson(), cancellationToken);

        /// <summary>
        /// Submits a pre-built envelope.
        /// </summary>
        /// <remarks>
        /// For envelopes built elsewhere, and for testing rejection paths -- a
        /// tampered body cannot be expressed through <see cref="SubmitAsync"/>,
        /// because the builder would re-sign it into a valid transaction.
        /// A redirect is not followed: a 3xx reply comes back as a response that
        /// is not committed, so the base URL must be the node's own.
        /// </remarks>
        /// <exception cref="HttpRequestException">
        /// The request failed, or the reply body is larger than 32 MiB.
        /// </exception>
        /// <exception cref="TaskCanceledException">
        /// <paramref name="cancellationToken"/> was cancelled, or the client's
        /// timeout elapsed, in which case the inner exception is a
        /// <see cref="TimeoutException"/>.
        /// </exception>
        public async Task<LedgerResponse> SubmitRawAsync(string body, CancellationToken cancellationToken = default)
        {
            // HttpClient.Timeout stops at the headers with ResponseHeadersRead,
            // so the same limit is applied here to the body as well.
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_http.Timeout);

            using var request = new HttpRequestMessage(HttpMethod.Post, BaseUrl + "/")
            {
                Content = new StringContent(body, new UTF8Encoding(false), "application/json"),
#if NET5_0_OR_GREATER
                // SendAsync does not apply these two; the other defaults it does.
                Version = _http.DefaultRequestVersion,
                VersionPolicy = _http.DefaultVersionPolicy,
#endif
            };
            try
            {
                using var response = await _http
                    .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                    .ConfigureAwait(false);
                var raw = await ReadBodyAsync(response.Content, timeout.Token).ConfigureAwait(false);
                return new LedgerResponse(raw, (int)response.StatusCode);
            }
            // The same exceptions HttpClient itself reports, rather than ones
            // that carry the linked token above.
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw new TaskCanceledException(Task.FromCanceled(cancellationToken));
            }
            catch (OperationCanceledException e) when (timeout.IsCancellationRequested)
            {
                var message = "The request was canceled due to the configured HttpClient.Timeout of " +
                    $"{_http.Timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)} seconds elapsing.";
                throw new TaskCanceledException(message, new TimeoutException(message, e));
            }
        }

        private async Task<string> ReadBodyAsync(HttpContent content, CancellationToken cancellationToken)
        {
            var limit = Math.Min(MaxReplyBytes, _http.MaxResponseContentBufferSize);
            using var stream = await content.ReadAsStreamAsync().ConfigureAwait(false);
            // Disposing the stream interrupts a pending read on frameworks
            // where the token alone does not.
            using var registration = cancellationToken.Register(
                static state => ((Stream)state!).Dispose(), stream);

            using var buffer = new MemoryStream();
            var chunk = new byte[81920];
            try
            {
                int read;
                while ((read = await stream.ReadAsync(chunk, 0, chunk.Length, cancellationToken)
                           .ConfigureAwait(false)) > 0)
                {
                    if (buffer.Length + read > limit)
                    {
                        throw new HttpRequestException($"The reply is larger than the {limit} byte limit");
                    }
                    buffer.Write(chunk, 0, read);
                }
            }
            catch (Exception) when (cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException(cancellationToken);
            }
            catch (IOException e)
            {
                throw new HttpRequestException("Error while reading the reply", e);
            }
            cancellationToken.ThrowIfCancellationRequested();

            // Through HttpContent so the reply's declared charset still applies.
            using var bytes = new ByteArrayContent(buffer.ToArray());
            bytes.Headers.ContentType = content.Headers.ContentType;
            return await bytes.ReadAsStringAsync().ConfigureAwait(false);
        }

        /// <summary>
        /// Onboards a new identity.
        /// </summary>
        /// <remarks>
        /// Throws if the ledger rejected it, rather than returning an Identity
        /// with an empty stream id -- an onboarding that silently produced no
        /// identity is a failure that surfaces three calls later.
        /// </remarks>
        public async Task<Identity> OnboardAsync(ISigner signer, CancellationToken cancellationToken = default)
        {
            var response = await SubmitAsync(Transaction.Onboard(signer), cancellationToken).ConfigureAwait(false);
            if (!response.Committed || response.NewStreams.Count == 0)
            {
                throw new InvalidOperationException($"Onboard failed: {response.Raw}");
            }
            return new Identity(response.NewStreams[0], signer);
        }

        /// <summary>
        /// Subscribes to server-sent events.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Cancelling the token closes the connection -- the same guarantee the
        /// other SDKs give. With a callback API that would be the caller's job
        /// and the thing they forget, leaving a node holding connections for
        /// subscribers that are gone.
        /// </para>
        /// <para>
        /// The parser handles the framing rules that matter: multiple
        /// <c>data:</c> lines concatenate with newlines, <c>:</c> comment lines
        /// (heartbeats) are ignored rather than delivered as empty events, and
        /// <c>event:</c>/<c>id:</c> do not leak into the following event.
        /// </para>
        /// <para>
        /// Deprecated. ActiveCore is deprecated and no longer serves events; a
        /// node's own events feed is reachable only from the node's host. Run
        /// your own server-sent events listener there. Removed in the next
        /// major version.
        /// </para>
        /// </remarks>
        [Obsolete("Events are served on the node's host only; ActiveCore is deprecated. Run your own server-sent events listener on the node's host. Removed in the next major version.")]
        public async IAsyncEnumerable<LedgerEvent> SubscribeAsync(
            string pathOrUrl,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            var target = pathOrUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                         pathOrUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                ? pathOrUrl
                : BaseUrl + pathOrUrl;

            using var request = new HttpRequestMessage(HttpMethod.Get, target);
            request.Headers.Add("Accept", "text/event-stream");
            request.Headers.Add("Cache-Control", "no-cache");

            using var response = await _http
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);

            // Without this a rejected subscription becomes an empty event
            // stream: the caller waits forever for events that were never
            // coming, and nothing anywhere reports a problem. Pointing a
            // subscription at a node instead of Activecore returns 403, and
            // that is a mistake worth being told about immediately.
            response.EnsureSuccessStatusCode();

            using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var reader = new StreamReader(stream, new UTF8Encoding(false));

            // Disposing the stream is what actually interrupts a pending read.
            // The token passed to SendAsync only covers sending the request and
            // receiving the headers; after that it has no effect, so without
            // this a cancelled subscription would sit blocked until the server
            // next sent something -- possibly forever on an idle stream.
            using var registration = cancellationToken.Register(
                static state => ((Stream)state!).Dispose(), stream);

            string? name = null;
            string? id = null;
            var data = new List<string>();

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                string? line;
                try
                {
                    // Not EndOfStream: that property performs a BLOCKING read to
                    // fill its buffer, which on an event stream means occupying
                    // a thread until the next event arrives. A null from
                    // ReadLineAsync is the real end-of-stream signal.
                    line = await reader.ReadLineAsync().ConfigureAwait(false);
                    // Disposing the stream can surface as end-of-stream rather
                    // than an exception, which would end the sequence cleanly
                    // instead of reporting the cancellation.
                    if (line is null) cancellationToken.ThrowIfCancellationRequested();
                }
                catch (Exception) when (cancellationToken.IsCancellationRequested)
                {
                    // The read failed because the registration above disposed
                    // the stream. That is a cancellation, not a transport fault.
                    throw new OperationCanceledException(cancellationToken);
                }

                if (line is null) break;
                line = line.TrimEnd('\r');

                if (line.Length == 0)
                {
                    if (data.Count > 0)
                    {
                        yield return new LedgerEvent(name, string.Join("\n", data), id);
                        data.Clear();
                        name = null;
                        id = null;
                    }
                    continue;
                }

                if (line.StartsWith(":", StringComparison.Ordinal))
                {
                    // Comment or heartbeat. Ignored deliberately.
                }
                else if (line.StartsWith("event:", StringComparison.Ordinal))
                {
                    name = StripOneSpace(line.Substring("event:".Length));
                }
                else if (line.StartsWith("id:", StringComparison.Ordinal))
                {
                    id = StripOneSpace(line.Substring("id:".Length));
                }
                else if (line.StartsWith("data:", StringComparison.Ordinal))
                {
                    data.Add(StripOneSpace(line.Substring("data:".Length)));
                }
            }

            // A stream ending without a trailing blank line still has a
            // complete event pending.
            if (data.Count > 0)
            {
                yield return new LedgerEvent(name, string.Join("\n", data), id);
            }
        }

        [Obsolete("Events are served on the node's host only; ActiveCore is deprecated. Run your own server-sent events listener on the node's host. Removed in the next major version.")]
        private string RequireCore()
        {
            if (string.IsNullOrEmpty(CoreUrl))
            {
                throw new InvalidOperationException(
                    "No Activecore URL was configured. Event streams are served by " +
                    "Activecore, a separate service from the node - pass coreUrl to " +
                    "the constructor.");
            }
            return CoreUrl!;
        }

        /// <summary>
        /// Subscribes to activity: every stream change on the ledger, or the
        /// changes to one stream when <paramref name="streamId"/> is given.
        /// </summary>
        /// <remarks>
        /// This is the stream that fires for ordinary transactions. Contract
        /// events (<see cref="SubscribeToContractEventsAsync"/>) are a
        /// different feed and only carry what a contract explicitly emitted,
        /// so a subscriber watching there sees nothing for a transaction that
        /// emitted no event -- which looks exactly like a broken subscription.
        /// </remarks>
        [Obsolete("Events are served on the node's host only; ActiveCore is deprecated. Run your own server-sent events listener on the node's host. Removed in the next major version.")]
        public IAsyncEnumerable<LedgerEvent> SubscribeToActivityAsync(
            string? streamId = null, CancellationToken cancellationToken = default)
        {
            var path = streamId is null
                ? "/api/activity/subscribe"
                : $"/api/activity/subscribe/{Uri.EscapeDataString(streamId)}";
            return SubscribeAsync(RequireCore() + path, cancellationToken);
        }

        /// <summary>
        /// Subscribes to events emitted by contracts: all of them, those from
        /// one contract, or one named event from one contract.
        /// </summary>
        [Obsolete("Events are served on the node's host only; ActiveCore is deprecated. Run your own server-sent events listener on the node's host. Removed in the next major version.")]
        public IAsyncEnumerable<LedgerEvent> SubscribeToContractEventsAsync(
            string? contract = null, string? eventName = null,
            CancellationToken cancellationToken = default)
        {
            if (contract is null && eventName is not null)
            {
                throw new ArgumentException(
                    "An event name needs the contract it belongs to", nameof(eventName));
            }

            var path = "/api/events";
            if (contract is not null) path += "/" + Uri.EscapeDataString(contract);
            if (eventName is not null) path += "/" + Uri.EscapeDataString(eventName);
            return SubscribeAsync(RequireCore() + path, cancellationToken);
        }

        /// <summary>
        /// Removes the single optional space after a field's colon.
        /// </summary>
        /// <remarks>
        /// One space, not Trim(). The event-stream format defines exactly one
        /// optional space as framing; every other byte is payload. Trimming
        /// would quietly alter a data field with meaningful leading or trailing
        /// whitespace, and the damage would only show up in whatever consumed
        /// the value later.
        /// </remarks>
        private static string StripOneSpace(string value) =>
            value.Length > 0 && value[0] == ' ' ? value.Substring(1) : value;

        /// <summary>Disposes the HttpClient, but only if this client created it.</summary>
        public void Dispose()
        {
            if (_ownsHttp)
            {
                _http.Dispose();
            }
        }
    }
}
