using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A05_Injection;

/// <summary>HARDENED (A05): parameterised LINQ with LIKE-wildcard escaping, scoped to the caller.</summary>
public static class A05HardenedEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a05").WithTags("A05 Injection (hardened)");
        g.MapGet("/invoices/search", SearchAsync).RequireAuthorization();
    }

    private static async Task<IResult> SearchAsync(string? term, ClaimsPrincipal user, AppDbContext db)
    {
        if (string.IsNullOrEmpty(term) || term.Length > 100)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "term is required (max 100 characters).");
        }

        var username = user.Username();
        var pattern = "%" + EscapeLike(term) + "%";

        var invoices = await db.Invoices.AsNoTracking()
            .Where(i => i.OwnerUsername == username && EF.Functions.Like(i.Notes, pattern, "\\"))
            .ToListAsync();

        return TypedResults.Ok(invoices.Select(i => new InvoiceDto(i.Id, i.OwnerUsername, i.TenantId, i.Amount, i.Status, i.Notes)).ToList());
    }

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
}
