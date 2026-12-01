using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A10_ExceptionalConditions;

/// <summary>INTENTIONALLY VULNERABLE (A10): fail-open authorization, non-atomic transfer and leaked stack traces.</summary>
public static class A10VulnerableEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a10").WithTags("A10 Exceptional Conditions (vulnerable)");
        g.MapPost("/transfer", TransferAsync);
    }

    private static async Task<IResult> TransferAsync(TransferRequest request, AppDbContext db, TransferLimitChecker limits)
    {
        // VULNERABILITY 1: fail-open - any exception from the limit check (including an outage) is swallowed and the transfer proceeds.
        try
        {
            limits.CheckLimit(request.Amount, request.SimulateLimitServiceOutage);
        }
        catch
        {
            // ignore and proceed
        }

        try
        {
            // VULNERABILITY 2: debit is committed immediately; a later failure leaves the state corrupted (no transaction).
            await BalanceOps.DebitUncheckedAsync(db, request.FromUser, request.Amount);

            if (request.SimulateFault)
            {
                throw new InvalidOperationException("Simulated fault before crediting the recipient.");
            }

            await BalanceOps.CreditAsync(db, request.ToUser, request.Amount);

            return Results.Ok(new TransferResponse(
                await BalanceOps.GetBalanceAsync(db, request.FromUser),
                await BalanceOps.GetBalanceAsync(db, request.ToUser)));
        }
        catch (Exception ex)
        {
            // VULNERABILITY 3: the raw exception, stack trace and file paths are returned to the caller.
            return Results.Json(new { error = ex.Message, stackTrace = ex.ToString() }, statusCode: StatusCodes.Status500InternalServerError);
        }
    }
}
