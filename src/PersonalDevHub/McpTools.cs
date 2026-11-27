using Microsoft.EntityFrameworkCore;

namespace PersonalDevHub;

public static class McpTools
{
    public static readonly object[] Definitions =
    [
        new { name = "list_projects", description = "Show the repository granted to this session.", inputSchema = new { type = "object", properties = new { }, additionalProperties = false } },
        new { name = "get_project_status", description = "Get project details and the latest saved development handoff.", inputSchema = new { type = "object", properties = new { }, additionalProperties = false } },
        new { name = "list_files", description = "List files and folders in the granted private GitHub repository.", inputSchema = new { type = "object", properties = new { path = new { type = "string" }, @ref = new { type = "string" } }, additionalProperties = false } },
        new { name = "read_file", description = "Read a text file from the granted repository, max 1 MB.", inputSchema = new { type = "object", properties = new { path = new { type = "string" }, @ref = new { type = "string" } }, required = new[] { "path" }, additionalProperties = false } }
    ];
    public static async Task<object> StatusAsync(PdhDb db, Grant g)
    {
        var handoff = await db.Handoffs.Where(x => x.ProjectId == g.ProjectId).OrderByDescending(x => x.CreatedAt).FirstOrDefaultAsync();
        return new { project = g.ProjectName, repository = $"{g.Owner}/{g.Repo}", branch = g.DefaultBranch,
            latest_handoff = handoff == null ? null : new { handoff.Title, handoff.Body, handoff.CreatedAt } };
    }
}
