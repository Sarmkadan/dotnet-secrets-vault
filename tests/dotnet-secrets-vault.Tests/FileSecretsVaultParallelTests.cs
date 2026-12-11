namespace DotnetSecretsVault.Tests;

public sealed class FileSecretsVaultParallelTests : IAsyncLifetime
{
    private const string OldPassphrase = "test-old-passphrase-not-a-secret";
    private const string NewPassphrase = "test-new-passphrase-not-a-secret";
    private const int KeyCount = 20;
    private const int WorkerCount = 8;
    private const int OperationsPerWorker = 50;
    private const int ManySecretCount = 2_000;

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"vault-parallel-tests-{Guid.NewGuid():N}");

    public Task InitializeAsync() => Task.CompletedTask;

    public Task DisposeAsync()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }

        return Task.CompletedTask;
    }

    [Fact]
    public async Task ParallelSetGetRemove_FinalStateConsistentAfterReopen()
    {
        var options = CreateOptions(OldPassphrase);
        var expected = new Dictionary<string, string>(StringComparer.Ordinal);

        await using (var vault = await FileSecretsVault.OpenAsync(options))
        {
            var workers = Enumerable.Range(0, WorkerCount)
                .Select(worker => RunWorkerAsync(vault, worker))
                .ToArray();

            foreach (var model in await Task.WhenAll(workers).WaitAsync(Timeout))
            {
                foreach (var (key, value) in model)
                {
                    expected.Add(key, value);
                }
            }
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions(OldPassphrase));

        var keys = await reopened.ListKeysAsync();
        Assert.Equal(expected.Keys.OrderBy(k => k, StringComparer.Ordinal), keys);

        for (var i = 0; i < KeyCount; i++)
        {
            var key = KeyName(i);
            Assert.Equal(expected.GetValueOrDefault(key), await reopened.GetAsync(key));
        }
    }

    [Fact]
    public async Task RotateAsync_ConcurrentWithSets_AllValuesReadableWithNewPassphrase()
    {
        const int total = 100;
        const int beforeRotation = 50;
        var options = CreateOptions(OldPassphrase);

        await using (var vault = await FileSecretsVault.OpenAsync(options))
        {
            var pending = new List<Task>(total + 1);
            for (var i = 0; i < beforeRotation; i++)
            {
                pending.Add(vault.SetAsync(SecretKey(i), SecretValue(i)));
            }

            pending.Add(vault.RotateAsync(NewPassphrase));

            for (var i = beforeRotation; i < total; i++)
            {
                pending.Add(vault.SetAsync(SecretKey(i), SecretValue(i)));
            }

            await Task.WhenAll(pending).WaitAsync(Timeout);
        }

        await using var reopened = await FileSecretsVault.OpenAsync(CreateOptions(NewPassphrase));

        for (var i = 0; i < total; i++)
        {
            Assert.Equal(SecretValue(i), await reopened.GetAsync(SecretKey(i)));
        }
    }

    [Fact]
    public async Task CancelledWaiter_DoesNotBreakGate()
    {
        var cipher = new HoldingCipher();
        var options = CreateOptions(OldPassphrase);
        options.Cipher = cipher;
        await using var vault = await FileSecretsVault.OpenAsync(options);

        for (var i = 0; i < ManySecretCount; i++)
        {
            await vault.SetAsync(SecretKey(i), SecretValue(i));
        }

        // Rotation runs on another thread and parks inside the gate until the waiter has been cancelled.
        cipher.HoldNextDecrypt();
        var rotation = Task.Run(() => vault.RotateAsync(NewPassphrase));
        Assert.True(cipher.WaitForHeldDecrypt(), "Rotation did not reach the gate-protected decrypt loop");

        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(1));
        var waiter = vault.GetAsync(SecretKey(0), cancellation.Token);

        try
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiter.WaitAsync(Timeout));
        }
        finally
        {
            cipher.Release();
        }

        await rotation.WaitAsync(Timeout);

        Assert.Equal(SecretValue(0), await vault.GetAsync(SecretKey(0)).WaitAsync(Timeout));
    }

    /// <summary>
    /// Test cipher that, once armed with <see cref="HoldNextDecrypt"/>, blocks the next decryption until
    /// <see cref="Release"/> is called. Used to keep the vault gate held for a deterministic duration.
    /// </summary>
    private sealed class HoldingCipher : ISecretCipher
    {
        private readonly AesGcmSecretCipher _inner = new();
        private readonly TaskCompletionSource<bool> _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _hold;

        public string AlgorithmId => _inner.AlgorithmId;

        public void HoldNextDecrypt() => Volatile.Write(ref _hold, 1);

        public bool WaitForHeldDecrypt() => _entered.Task.Wait(Timeout);

        public void Release() => _release.TrySetResult(true);

        public byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
        {
            return _inner.Encrypt(key, plaintext, associatedData);
        }

        public byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> blob, ReadOnlySpan<byte> associatedData = default)
        {
            if (Interlocked.Exchange(ref _hold, 0) != 0)
            {
                _entered.TrySetResult(true);
                _release.Task.Wait(Timeout);
            }

            return _inner.Decrypt(key, blob, associatedData);
        }
    }

    /// <summary>
    /// Runs a deterministic sequence of operations for one worker. The worker writes only the keys it owns
    /// (keys whose index modulo <see cref="WorkerCount"/> equals the worker index), so its local model is the
    /// exact expected state of those keys; it reads any key to create contention on the shared gate.
    /// </summary>
    /// <returns>The owned keys that should be present after the worker finishes, with their values.</returns>
    private static async Task<Dictionary<string, string>> RunWorkerAsync(FileSecretsVault vault, int worker)
    {
        var random = new Random(worker);
        var owned = Enumerable.Range(0, KeyCount)
            .Where(i => i % WorkerCount == worker)
            .Select(KeyName)
            .ToArray();
        var model = new Dictionary<string, string>(StringComparer.Ordinal);

        for (var op = 0; op < OperationsPerWorker; op++)
        {
            var roll = random.Next(10);
            if (roll < 5)
            {
                var key = owned[random.Next(owned.Length)];
                var value = $"w{worker}-op{op}";
                await vault.SetAsync(key, value);
                model[key] = value;
            }
            else if (roll < 7)
            {
                var key = owned[random.Next(owned.Length)];
                await vault.RemoveAsync(key);
                model.Remove(key);
            }
            else
            {
                var key = KeyName(random.Next(KeyCount));
                var value = await vault.GetAsync(key);
                if (owned.Contains(key))
                {
                    Assert.Equal(model.GetValueOrDefault(key), value);
                }
                else
                {
                    Assert.True(value is null || value.StartsWith('w'), $"Unexpected value for {key}");
                }
            }
        }

        return model;
    }

    private static string KeyName(int index) => $"k{index}";

    private static string SecretKey(int index) => $"secret-{index:D4}";

    private static string SecretValue(int index) => $"value-{index:D4}";

    private SecretsVaultOptions CreateOptions(string passphrase) => new()
    {
        FilePath = Path.Combine(_directory, "vault.json"),
        Passphrase = passphrase,
        KeyDerivation = new Pbkdf2KeyDerivation(iterations: 1_000),
    };
}
