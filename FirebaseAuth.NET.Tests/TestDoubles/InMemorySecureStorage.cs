using FirebaseAuth.NET.Storage;

namespace FirebaseAuth.NET.Tests.TestDoubles;

public sealed class InMemorySecureStorage : ISecureStorage
{
    public Dictionary<string, string> Values { get; } = new();

    public Task SetAsync(string k, string v)
    {
        Values[k] = v;
        return Task.CompletedTask;
    }

    public Task<string?> GetAsync(string k) =>
        Task.FromResult(Values.TryGetValue(k, out var v) ? v : null);

    public void Remove(string k) => Values.Remove(k);
}
