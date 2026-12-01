using Microsoft.EntityFrameworkCore;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A05_Injection;

/// <summary>INTENTIONALLY VULNERABLE (A05): SQL built by string concatenation and run through FromSqlRaw.</summary>
public static class A05VulnerableEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a05").WithTags("A05 Injection (vulnerable)");
        g.MapGet("/invoices/search", SearchAsync);
    }

    private static async Task<IResult> SearchAsync(string? term, AppDbContext db)
    {
        try
        {
            // VULNERABILITY: attacker-controlled text is concatenated into the SQL statement.
#pragma warning disable EF1002 // Intentional SQL injection for the lab; scoped to this single statement.
            var invoices = await db.Invoices
                .FromSqlRaw($"SELECT * FROM Invoices WHERE Notes LIKE '%{term}%'")
                .AsNoTracking()
                .ToListAsync();
#pragma warning restore EF1002

            return Results.Ok(invoices.Select(i => new InvoiceDto(i.Id, i.OwnerUsername, i.TenantId, i.Amount, i.Status, i.Notes)).ToList());
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex)
        {
            // Verbose SQL errors help attackers refine their payloads.
            return Results.Json(new ErrorResponse(ex.Message), statusCode: StatusCodes.Status500InternalServerError);
        }
    }
}
