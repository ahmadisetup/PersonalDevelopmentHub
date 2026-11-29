using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PersonalDevHub;

namespace PersonalDevHub.Tests;

public sealed class SecurityAndGitHubTests
{
    [Fact]
    public void Password_hash_verifies_and_rejects_tampered_or_malformed_hashes()
    {
        var hash = SecretService.HashPassword("a sufficiently long test password");

        Assert.True(SecretService.VerifyPassword("a sufficiently long test password", hash));
        Assert.False(SecretService.VerifyPassword("wrong password", hash));
        Assert.False(SecretService.VerifyPassword("password", "not.a.valid.hash"));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("src/Program.cs", "src/Program.cs")]
    [InlineData("folder/has space.txt", "folder/has%20space.txt")]
    [InlineData("a..b.txt", "a..b.txt")]
    public void Safe_repository_paths_are_encoded_without_overblocking_names(string input, string expected)
        => Assert.Equal(expected, GitHubService.SafePath(input));

    [Theory]
    [InlineData("../secret")]
    [InlineData("folder/../secret")]
    [InlineData("folder\\secret")]
    [InlineData("./file.txt")]
    public void Safe_repository_paths_reject_traversal(string input)
        => Assert.Throws<InvalidOperationException>(() => GitHubService.SafePath(input));

    [Fact]
    public async Task GitHub_validation_checks_read_access_and_sends_expected_api_headers()
    {
        using var connection = await OpenDatabaseAsync();
        var captured = new List<HttpRequestMessage>();
        using var http = new HttpClient(new StubHandler((request, _) =>
        {
            captured.Add(CloneRequest(request));
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"full_name\":\"octocat/Hello-World\"}", Encoding.UTF8, "application/json")
            };
        })) { BaseAddress = new Uri("https://api.github.com/") };
        using var provider = CreateDataProtectionProvider();
        var service = new GitHubService(http, connection.Db, new SecretService(provider.GetRequiredService<IDataProtectionProvider>()));

        var valid = await service.ValidateTokenForProjectsAsync("github_pat_test-token-not-a-secret", [new Project { Owner = "octocat", Repo = "Hello-World" }]);

        Assert.True(valid);
        var request = Assert.Single(captured);
        Assert.Equal("https://api.github.com/repos/octocat/Hello-World", request.RequestUri!.OriginalString);
        Assert.Equal("Bearer", request.Headers.Authorization!.Scheme);
        Assert.Equal("github_pat_test-token-not-a-secret", request.Headers.Authorization.Parameter);
        Assert.Contains(request.Headers.Accept, header => header.MediaType == "application/vnd.github+json");
        Assert.Equal("2022-11-28", request.Headers.GetValues("X-GitHub-Api-Version").Single());
    }

    [Fact]
    public async Task GitHub_validation_rejects_bad_credentials_without_returning_upstream_body()
    {
        using var connection = await OpenDatabaseAsync();
        using var http = new HttpClient(new StubHandler((_, _) => new HttpResponseMessage(HttpStatusCode.Unauthorized)
        {
            Content = new StringContent("credential rejected; do not surface upstream diagnostics")
        })) { BaseAddress = new Uri("https://api.github.com/") };
        using var provider = CreateDataProtectionProvider();
        var service = new GitHubService(http, connection.Db, new SecretService(provider.GetRequiredService<IDataProtectionProvider>()));

        Assert.False(await service.ValidateTokenForProjectsAsync("github_pat_invalid-token", [new Project { Owner = "octocat", Repo = "Hello-World" }]));
        Assert.False(await service.ValidateTokenForProjectsAsync("valid-shaped-token", []));
    }

    [Fact]
    public async Task Read_file_uses_encrypted_credential_encodes_path_and_decodes_text()
    {
        using var connection = await OpenDatabaseAsync();
        using var provider = CreateDataProtectionProvider();
        var secrets = new SecretService(provider.GetRequiredService<IDataProtectionProvider>());
        connection.Db.Secrets.Add(new SecretRecord { Name = "github_pat", ValueEncrypted = secrets.Encrypt("github_pat_mock") });
        await connection.Db.SaveChangesAsync();
        HttpRequestMessage? captured = null;
        using var http = new HttpClient(new StubHandler((request, _) =>
        {
            captured = CloneRequest(request);
            var json = "{\"type\":\"file\",\"encoding\":\"base64\",\"size\":5,\"path\":\"docs/hello world.txt\",\"content\":\"SGVsbG8=\"}";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        })) { BaseAddress = new Uri("https://api.github.com/") };
        var service = new GitHubService(http, connection.Db, secrets);

        var result = await service.ReadFileAsync(new Grant(1, 1, "Demo", "octocat", "Hello-World", "main"), "docs/hello world.txt", "main");

        Assert.Equal("https://api.github.com/repos/octocat/Hello-World/contents/docs/hello%20world.txt?ref=main", captured!.RequestUri!.OriginalString);
        Assert.Equal("github_pat_mock", captured.Headers.Authorization!.Parameter);
        Assert.Contains("\"content\":\"Hello\"", JsonSerializer.Serialize(result), StringComparison.Ordinal);
    }

    private static async Task<DatabaseFixture> OpenDatabaseAsync()
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        var options = new DbContextOptionsBuilder<PdhDb>().UseSqlite(connection).Options;
        var db = new PdhDb(options);
        await db.Database.EnsureCreatedAsync();
        return new DatabaseFixture(connection, db);
    }

    private static ServiceProvider CreateDataProtectionProvider()
    {
        return new ServiceCollection()
            .AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider())
            .BuildServiceProvider();
    }

    private static HttpRequestMessage CloneRequest(HttpRequestMessage request)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri);
        foreach (var header in request.Headers) copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
        return copy;
    }

    private sealed class DatabaseFixture(SqliteConnection connection, PdhDb db) : IDisposable
    {
        public PdhDb Db { get; } = db;
        public void Dispose() { Db.Dispose(); connection.Dispose(); }
    }

    private sealed class StubHandler(Func<HttpRequestMessage, CancellationToken, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(handler(request, cancellationToken));
    }
}
