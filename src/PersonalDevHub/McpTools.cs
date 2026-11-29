using Microsoft.EntityFrameworkCore;

namespace PersonalDevHub;

public static class McpTools
{
    private static readonly object EmptySchema = new { type = "object", properties = new { }, additionalProperties = false };
    private static readonly object ReadOnlyAnnotations = new { readOnlyHint = true, destructiveHint = false, idempotentHint = true, openWorldHint = false };

    public static readonly object[] Definitions =
    [
        new { name = "list_projects", description = "Show the repository granted to this session.", inputSchema = EmptySchema, annotations = ReadOnlyAnnotations },
        new { name = "get_project_status", description = "Get project details and the latest saved development handoff.", inputSchema = EmptySchema, annotations = ReadOnlyAnnotations },
        new { name = "list_files", description = "List files and folders in the granted private GitHub repository. An empty path lists the repository root.", inputSchema = new { type = "object", properties = new { path = new { type = "string", maxLength = 500 }, @ref = new { type = "string", maxLength = 255 } }, additionalProperties = false }, annotations = ReadOnlyAnnotations },
        new { name = "read_file", description = "Read a UTF-8 text file from the granted repository, up to 1 MB.", inputSchema = new { type = "object", properties = new { path = new { type = "string", maxLength = 500 }, @ref = new { type = "string", maxLength = 255 } }, required = new[] { "path" }, additionalProperties = false }, annotations = ReadOnlyAnnotations }
    ];

    public static async Task<object> StatusAsync(PdhDb db, Grant g)
    {
        var handoff = await db.Handoffs
            .FromSqlInterpolated($"SELECT * FROM Handoffs WHERE ProjectId = {g.ProjectId} ORDER BY CreatedAt DESC LIMIT 1")
            .AsNoTracking()
            .ToListAsync();
        var latest = handoff.FirstOrDefault();
        return new { project = g.ProjectName, repository = $"{g.Owner}/{g.Repo}", branch = g.DefaultBranch,
            latest_handoff = latest == null ? null : new { latest.Title, latest.Body, latest.CreatedAt } };
    }
}
