using System.Collections.Concurrent;
using System.Net;
using System.Text;
using FirebaseAuth.NET.Storage;

namespace FirebaseAuth.NET.Tests;

internal sealed class InMemoryStorage : ISecureStorage
{
    private readonly ConcurrentDictionary<string, string> _values = new();
    public Task SetAsync(string k, string v) { _values[k] = v; return Task.CompletedTask; }
    public Task<string?> GetAsync(string k) => Task.FromResult(_values.TryGetValue(k, out var v) ? v : null);
    public void Remove(string k) => _values.TryRemove(k, out _);
}

/// <summary>Records each request and answers it with the supplied responder.</summary>
internal sealed class FakeHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, Task<HttpResponseMessage>> _respond;
    private int _count;
    public ConcurrentQueue<string> Paths { get; } = new();
    public int Count => Volatile.Read(ref _count);

    public FakeHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) => _respond = respond;

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _count);
        Paths.Enqueue(request.RequestUri!.AbsolutePath);
        return _respond(request);
    }

    public static HttpResponseMessage Json(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
}
