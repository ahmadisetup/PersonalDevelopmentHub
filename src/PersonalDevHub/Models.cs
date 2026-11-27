using System.Security.Cryptography;
using System.Text;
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
}
public class Admin { public int Id { get; set; } public string PasswordHash { get; set; } = ""; }
public class AdminSession { public int Id { get; set; } public string TokenHash { get; set; } = ""; public DateTimeOffset ExpiresAt { get; set; } public DateTimeOffset? RevokedAt { get; set; } }
public class Project { public int Id { get; set; } public string Name { get; set; } = ""; public string Owner { get; set; } = ""; public string Repo { get; set; } = ""; public string DefaultBranch { get; set; } = "main"; }
public class SecretRecord { public int Id { get; set; } public string Name { get; set; } = ""; public string ValueEncrypted { get; set; } = ""; }
public class AiSession { public int Id { get; set; } public string Name { get; set; } = ""; public int ProjectId { get; set; } public string TokenHash { get; set; } = ""; public DateTimeOffset CreatedAt { get; set; } public DateTimeOffset ExpiresAt { get; set; } public DateTimeOffset? RevokedAt { get; set; } public bool CanRead { get; set; } }
public class Handoff { public int Id { get; set; } public int ProjectId { get; set; } public string Title { get; set; } = ""; public string Body { get; set; } = ""; public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow; }
public class AuditEvent { public int Id { get; set; } public string Event { get; set; } = ""; public string Detail { get; set; } = ""; public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow; }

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
        var parts = encoded.Split('.');
        if (parts.Length != 2) return false;
        try
        {
            var salt = Convert.FromBase64String(parts[0]);
            var expected = Convert.FromBase64String(parts[1]);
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
        db.Admins.Add(new Admin { PasswordHash = SecretService.HashPassword(password) });
        await db.SaveChangesAsync();
    }
}
public static class AdminAuth
{
    public static async Task<bool> Valid(HttpContext ctx, PdhDb db, SecretService sec)
    {
        var token = ctx.Request.Cookies["pdh_admin"];
        if (string.IsNullOrWhiteSpace(token)) return false;
        var hash = sec.Hash(token);
        return await db.AdminSessions.AnyAsync(x => x.TokenHash == hash && x.RevokedAt == null && x.ExpiresAt > DateTimeOffset.UtcNow);
    }
}
public sealed class AccessService(PdhDb db, SecretService sec)
{
    public async Task<Grant?> ValidateAsync(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 300) return null;
        var hash = sec.Hash(raw);
        var s = await db.AiSessions.FirstOrDefaultAsync(x => x.TokenHash == hash && x.RevokedAt == null && x.ExpiresAt > DateTimeOffset.UtcNow && x.CanRead);
        if (s == null) return null;
        var p = await db.Projects.FindAsync(s.ProjectId);
        return p == null ? null : new Grant(s.Id, p.Id, p.Name, p.Owner, p.Repo, p.DefaultBranch);
    }
}
public record Grant(int SessionId, int ProjectId, string ProjectName, string Owner, string Repo, string DefaultBranch);
