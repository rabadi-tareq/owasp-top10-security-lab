using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A06_InsecureDesign;

/// <summary>HARDENED (A06): authoritative server-side price, validated input, atomic single-statement coupon redemption.</summary>
public static class A06HardenedEndpoints
{
    public const int MaxQuantity = 100;

    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a06").WithTags("A06 Insecure Design (hardened)");
        g.MapPost("/checkout", CheckoutAsync).RequireAuthorization();
        g.MapPost("/coupons/redeem", RedeemAsync).RequireAuthorization();
    }

    private static async Task<IResult> CheckoutAsync(CheckoutRequest request, ClaimsPrincipal user, AppDbContext db)
    {
        if (request.Quantity is < 1 or > MaxQuantity)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status400BadRequest, title: $"quantity must be between 1 and {MaxQuantity}.");
        }

        // The client-supplied UnitPrice is deliberately ignored.
        var product = await db.Products.AsNoTracking().FirstOrDefaultAsync(p => p.Id == request.ProductId);
        if (product is null)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status404NotFound, title: "Unknown product.");
        }

        var total = product.Price * request.Quantity;
        var username = user.Username();

        await using var tx = await db.Database.BeginTransactionAsync();
        if (await BalanceOps.TryDebitAsync(db, username, total) == 0)
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status402PaymentRequired, title: "Insufficient funds.");
        }

        var order = new Order { Username = username, ProductId = product.Id, Quantity = request.Quantity, UnitPrice = product.Price, Total = total };
        db.Orders.Add(order);
        await db.SaveChangesAsync();
        await tx.CommitAsync();

        var balance = await BalanceOps.GetBalanceAsync(db, username);
        return TypedResults.Ok(new CheckoutResponse(order.Id, product.Id, request.Quantity, product.Price, total, balance));
    }

    private static async Task<IResult> RedeemAsync(CouponRedeemRequest request, ClaimsPrincipal user, AppDbContext db)
    {
        var username = user.Username();

        await using var tx = await db.Database.BeginTransactionAsync();

        // Atomic compare-and-set: exactly one concurrent caller can flip IsRedeemed from 0 to 1.
        var claimed = await db.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE Coupons SET IsRedeemed = 1 WHERE Code = {request.Code} AND IsRedeemed = 0");

        if (claimed == 0)
        {
            await tx.RollbackAsync();
            var exists = await db.Coupons.AsNoTracking().AnyAsync(c => c.Code == request.Code);
            return TypedResults.Problem(
                statusCode: exists ? StatusCodes.Status409Conflict : StatusCodes.Status404NotFound,
                title: exists ? "Coupon already redeemed." : "Unknown coupon.");
        }

        var credit = await db.Coupons.AsNoTracking().Where(c => c.Code == request.Code).Select(c => c.Credit).SingleAsync();
        await BalanceOps.CreditAsync(db, username, credit);
        await tx.CommitAsync();

        var balance = await BalanceOps.GetBalanceAsync(db, username);
        return TypedResults.Ok(new CouponRedeemResponse(request.Code, credit, balance));
    }
}
