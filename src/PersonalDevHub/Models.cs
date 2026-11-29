using System.Security.Cryptography;
using System.Text;
using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

namespace PersonalDevHub;

public sealed class PdhDb(DbContextOptions<PdhDb> options) : DbContext(options)
{
    public DbSet<Admin> Admins => Set<Admin>();
    public DbSet<AdminSession> AdminSessions => Set<AdminSession>();
    public DbSet<Project> Projects => Set<Project>();
    public DbSet<SecretRecord> Secrets => Set<SecretRecord>();
    public DbSet<AiSession> AiSessions => Set<AiSession>();
    public DbSet<Handoff> Handoffs => Set<Handoff>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<LoginAttempt> LoginAttempts => Set<LoginAttempt>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
        => modelBuilder.Entity<LoginAttempt>().HasKey(x => x.ClientKey);
}
public class Admin { public int Id { get; set; } public string PasswordHash { get; set; } = ""; }
public class AdminSession { public int Id { get; set; } public string TokenHash { get; set; } = ""; public DateTimeOffset ExpiresAt { get; set; } public DateTimeOffset? RevokedAt { get; set; } }
public class Project { public int Id { get; set; } public string Name { get; set; } = ""; public string Owner { get; set; } = ""; public string Repo { get; set; } = ""; public string DefaultBranch { get; set; } = "main"; }
public class SecretRecord { public int Id { get; set; } public string Name { get; set; } = ""; public string ValueEncrypted { get; set; } = ""; }
public class AiSession { public int Id { get; set; } public string Name { get; set; } = ""; public int ProjectId { get; set; } public string TokenHash { get; set; } = ""; public DateTimeOffset CreatedAt { get; set; } public DateTimeOffset ExpiresAt { get; set; } public DateTimeOffset? RevokedAt { get; set; } public bool CanRead { get; set; } }
public class Handoff { public int Id { get; set; } public int ProjectId { get; set; } public string Title { get; set; } = ""; public string Body { get; set; } = ""; public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow; }
public class AuditEvent { public int Id { get; set; } public string Event { get; set; } = ""; public string Detail { get; set; } = ""; public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow; }
public class LoginAttempt { public string ClientKey { get; set; } = ""; public int FailureCount { get; set; } public long WindowStartedUnix { get; set; } public long? LockedUntilUnix { get; set; } }

public sealed class SecretService(IDataProtectionProvider provider)
{
    private readonly IDataProtector _protector = provider.CreateProtector("PDH.Secret.v1");
    public string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    public string Encrypt(string value) => _protector.Protect(value);
    public string Decrypt(string value) => _protector.Unprotect(value);
    public static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 310_000, HashAlgorithmName.SHA256, 32);
        return Convert.ToBase64String(salt) + "." + Convert.ToBase64String(hash);
    }
    public static bool VerifyPassword(string password, string encoded)
    {
        if (password.Length > 1024 || encoded.Length > 256) return false;
        var parts = encoded.Split('.');
        if (parts.Length != 2) return false;
        try
        {
            var salt = Convert.FromBase64String(parts[0]);
            var expected = Convert.FromBase64String(parts[1]);
            if (salt.Length != 16 || expected.Length != 32) return false;
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, 310_000, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch { return false; }
    }
}
public static class Bootstrap
{
    public static async Task EnsureAdminAsync(PdhDb db)
    {
        if (await db.Admins.AnyAsync()) return;
        var password = Environment.GetEnvironmentVariable("PDH_ADMIN_PASSWORD");
        if (string.IsNullOrWhiteSpace(password))
        {
            password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
            Console.WriteLine("\n=== PDH ONE-TIME ADMIN PASSWORD ===\n" + password + "\nSave it now; it will not be shown again.\n===================================\n");
        }
        else if (password.Length < 14 || password.Length > 1024)
        {
            throw new InvalidOperationException("PDH_ADMIN_PASSWORD must be between 14 and 1024 characters on first start.");
        }
        db.Admins.Add(new Admin { PasswordHash = SecretService.HashPassword(password) });
        await db.SaveChangesAsync();
    }
}
public static class AdminAuth
{
    public static async Task<bool> Valid(HttpContext ctx, PdhDb db, SecretService sec)
    {
        var token = ctx.Request.Cookies["pdh_admin"];
        if (string.IsNullOrWhiteSpace(token) || token.Length != 64) return false;
        var hash = sec.Hash(token);
        var session = await db.AdminSessions.AsNoTracking().FirstOrDefaultAsync(x => x.TokenHash == hash && x.RevokedAt == null);
        return session != null && session.ExpiresAt > DateTimeOffset.UtcNow;
    }
}
public sealed class AccessService(PdhDb db, SecretService sec)
{
    public async Task<Grant?> ValidateAsync(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 300) return null;
        var hash = sec.Hash(raw);
        var s = await db.AiSessions.AsNoTracking().FirstOrDefaultAsync(x => x.TokenHash == hash && x.RevokedAt == null && x.CanRead);
        if (s == null || s.ExpiresAt <= DateTimeOffset.UtcNow) return null;
        var p = await db.Projects.FindAsync(s.ProjectId);
        return p == null ? null : new Grant(s.Id, p.Id, p.Name, p.Owner, p.Repo, p.DefaultBranch);
    }
}
public record Grant(int SessionId, int ProjectId, string ProjectName, string Owner, string Repo, string DefaultBranch);

public sealed class LoginProtectionService(PdhDb db)
{
    private const int MaxFailures = 5;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan Lockout = TimeSpan.FromMinutes(15);

    public static string KeyFor(IPAddress? address)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(address?.MapToIPv6().ToString() ?? "unknown")));

    public async Task<DateTimeOffset?> GetLockoutAsync(IPAddress? address)
    {
        var key = KeyFor(address);
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var attempt = await db.LoginAttempts.AsNoTracking().SingleOrDefaultAsync(x => x.ClientKey == key);
        return attempt?.LockedUntilUnix is long until && until > now ? DateTimeOffset.FromUnixTimeSeconds(until) : null;
    }

    public async Task RecordFailureAsync(IPAddress? address)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var cutoff = now - (long)Window.TotalSeconds;
        var lockedUntil = now + (long)Lockout.TotalSeconds;
        var key = KeyFor(address);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO LoginAttempts (ClientKey, FailureCount, WindowStartedUnix, LockedUntilUnix)
            VALUES ({key}, 1, {now}, NULL)
            ON CONFLICT(ClientKey) DO UPDATE SET
                FailureCount = CASE WHEN WindowStartedUnix <= {cutoff} THEN 1 ELSE FailureCount + 1 END,
                WindowStartedUnix = CASE WHEN WindowStartedUnix <= {cutoff} THEN {now} ELSE WindowStartedUnix END,
                LockedUntilUnix = CASE
                    WHEN (CASE WHEN WindowStartedUnix <= {cutoff} THEN 1 ELSE FailureCount + 1 END) >= {MaxFailures}
                    THEN {lockedUntil} ELSE LockedUntilUnix END;
            """);
        await db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM LoginAttempts WHERE WindowStartedUnix < {now - 86_400} AND (LockedUntilUnix IS NULL OR LockedUntilUnix < {now})");
    }

    public Task ClearAsync(IPAddress? address)
        => db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM LoginAttempts WHERE ClientKey = {KeyFor(address)}");
}

public static partial class ProjectValidation
{
    [GeneratedRegex("^[A-Za-z0-9_.-]{1,100}$", RegexOptions.CultureInvariant)]
    private static partial Regex SlugPattern();

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$", RegexOptions.CultureInvariant)]
    private static partial Regex BranchPattern();

    public static bool IsValidSlug(string value)
        => SlugPattern().IsMatch(value) && value is not ("." or "..");

    public static bool IsValidBranch(string value)
        => BranchPattern().IsMatch(value) && !value.Contains("..", StringComparison.Ordinal)
           && !value.Contains("@{", StringComparison.Ordinal) && !value.Contains("//", StringComparison.Ordinal)
           && !value.EndsWith('/') && !value.EndsWith('.') && !value.EndsWith(".lock", StringComparison.OrdinalIgnoreCase);
}
