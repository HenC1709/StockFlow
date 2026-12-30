using System.Net;

namespace TiendaBodegas.LanHost;

/// <summary>
/// Bounded-memory per-origin fixed-window rate limiter for sensitive endpoints (login and pairing).
/// Prevents unbounded dictionary growth while avoiding heavy external rate-limiting infrastructure (C8).
/// </summary>
public sealed class LanRateLimiter
{
    public const int MaxTrackedKeys = 128;
    private static readonly TimeSpan WindowDuration = TimeSpan.FromMinutes(1);

    private sealed class Bucket
    {
        public DateTime WindowStartUtc { get; set; }
        public int Count { get; set; }
    }

    private readonly TimeProvider _timeProvider;
    private readonly object _sync = new();
    private readonly Dictionary<string, Bucket> _buckets = new(StringComparer.Ordinal);

    public LanRateLimiter(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Evaluates whether <paramref name="originIp"/> is allowed under <paramref name="bucketCategory"/>
    /// with a ceiling of <paramref name="maxRequestsPerMinute"/>.
    /// </summary>
    public bool TryAcquire(
        string bucketCategory,
        IPAddress? originIp,
        int maxRequestsPerMinute,
        out int retryAfterSeconds)
    {
        retryAfterSeconds = 0;
        if (maxRequestsPerMinute <= 0)
            return true;

        var normalizedIp = originIp == null
            ? "unknown"
            : (originIp.IsIPv4MappedToIPv6 ? originIp.MapToIPv4() : originIp).ToString();
        var key = $"{bucketCategory}|{normalizedIp}";
        var nowUtc = _timeProvider.GetUtcNow().UtcDateTime;

        lock (_sync)
        {
            if (_buckets.TryGetValue(key, out var bucket))
            {
                var elapsed = nowUtc - bucket.WindowStartUtc;
                if (elapsed >= WindowDuration)
                {
                    bucket.WindowStartUtc = nowUtc;
                    bucket.Count = 1;
                    return true;
                }

                if (bucket.Count >= maxRequestsPerMinute)
                {
                    retryAfterSeconds = Math.Max(1, (int)Math.Ceiling((WindowDuration - elapsed).TotalSeconds));
                    return false;
                }

                bucket.Count++;
                return true;
            }

            if (_buckets.Count >= MaxTrackedKeys)
                EvictExpiredOrOldestLocked(nowUtc);

            _buckets[key] = new Bucket
            {
                WindowStartUtc = nowUtc,
                Count = 1
            };
            return true;
        }
    }

    private void EvictExpiredOrOldestLocked(DateTime nowUtc)
    {
        var expired = _buckets
            .Where(kv => nowUtc - kv.Value.WindowStartUtc >= WindowDuration)
            .Select(kv => kv.Key)
            .ToList();

        foreach (var key in expired)
            _buckets.Remove(key);

        if (_buckets.Count < MaxTrackedKeys)
            return;

        string? oldestKey = null;
        var oldestStart = DateTime.MaxValue;
        foreach (var (key, bucket) in _buckets)
        {
            if (bucket.WindowStartUtc < oldestStart)
            {
                oldestStart = bucket.WindowStartUtc;
                oldestKey = key;
            }
        }

        if (oldestKey != null)
            _buckets.Remove(oldestKey);
    }
}
