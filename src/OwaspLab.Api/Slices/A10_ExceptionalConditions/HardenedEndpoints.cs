using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A10_ExceptionalConditions;

/// <summary>HARDENED (A10): fail-closed checks, atomic transaction with rollback, ProblemDetails via IExceptionHandler.</summary>
public static class A10HardenedEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a10").WithTags("A10 Exceptional Conditions (hardened)");
        g.MapPost("/transfer", TransferAsync).RequireAuthorization();
    }

    private static async Task<IResult> TransferAsync(
        TransferRequest request, ClaimsPrincipal user, AppDbContext db, TransferLimitChecker limits, ILogger<TransferLimitChecker> logger)
    {
        // Fail closed: anything unexpected while authorizing/validating denies the request.
        try
        {
            if (!string.Equals(request.FromUser, user.Username(), StringComparison.Ordinal))
            {
                return TypedResults.Problem(statusCode: StatusCodes.Status403Forbidden, title: "You can only transfer from your own account.");
            }

            if (request.Amount <= 0)
            {
                return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: "Amount must be positive.");
            }

            limits.CheckLimit(request.Amount, request.SimulateLimitServiceOutage);
        }
        catch (TransferLimitExceededException)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status422UnprocessableEntity, title: "Transfer limit exceeded.");
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Transfer authorization could not be completed; denying (fail closed).");
            return TypedResults.Problem(statusCode: StatusCodes.Status403Forbidden, title: "Transfer denied.");
        }

        if (!await db.Users.AnyAsync(u => u.Username == request.ToUser))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status404NotFound, title: "Recipient not found.");
        }

        // Atomic debit + credit: any exception disposes the transaction without commit (rollback) and is
        // translated into a ProblemDetails response by GlobalExceptionHandler.
        await using var tx = await db.Database.BeginTransactionAsync();

        if (await BalanceOps.TryDebitAsync(db, request.FromUser, request.Amount) == 0)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: "Insufficient funds.");
        }

        if (request.SimulateFault)
        {
            throw new InvalidOperationException("Simulated fault before crediting the recipient.");
        }

        await BalanceOps.CreditAsync(db, request.ToUser, request.Amount);
        await tx.CommitAsync();

        return TypedResults.Ok(new TransferResponse(
            await BalanceOps.GetBalanceAsync(db, request.FromUser),
            await BalanceOps.GetBalanceAsync(db, request.ToUser)));
    }
}
