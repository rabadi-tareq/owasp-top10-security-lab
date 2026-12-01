using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using OwaspLab.Contracts;

namespace OwaspLab.Api.Slices.A06_InsecureDesign;

/// <summary>INTENTIONALLY VULNERABLE (A06): client-trusted pricing and a TOCTOU coupon race.</summary>
public static class A06VulnerableEndpoints
{
    public static void Map(RouteGroupBuilder api)
    {
        var g = api.MapGroup("/a06").WithTags("A06 Insecure Design (vulnerable)");
        g.MapPost("/checkout", CheckoutAsync).RequireAuthorization();
        g.MapPost("/coupons/redeem", RedeemAsync).RequireAuthorization();
    }

    private static async Task<IResult> CheckoutAsync(CheckoutRequest request, ClaimsPrincipal user, AppDbContext db)
    {
        var product = await db.Products.AsNoTracking().FirstOrDefaultAsync(p => p.Id == request.ProductId);
        if (product is null)
        {
            return Results.NotFound(new ErrorResponse("Unknown product."));
        }

        // VULNERABILITY: the unit price comes from the client request body.
        var unitPrice = request.UnitPrice ?? product.Price;
        var total = unitPrice * request.Quantity;
        var username = user.Username();

        await BalanceOps.DebitUncheckedAsync(db, username, total);
        var order = new Order { Username = username, ProductId = product.Id, Quantity = request.Quantity, UnitPrice = unitPrice, Total = total };
        db.Orders.Add(order);
        await db.SaveChangesAsync();

        var balance = await BalanceOps.GetBalanceAsync(db, username);
        return Results.Ok(new CheckoutResponse(order.Id, product.Id, request.Quantity, unitPrice, total, balance));
    }

    private static async Task<IResult> RedeemAsync(CouponRedeemRequest request, ClaimsPrincipal user, AppDbContext db)
    {
        var coupon = await db.Coupons.AsNoTracking().FirstOrDefaultAsync(c => c.Code == request.Code);
        if (coupon is null)
        {
            return Results.NotFound(new ErrorResponse("Unknown coupon."));
        }

        // VULNERABILITY (TOCTOU): check ... delay ... act, with no atomicity or concurrency control.
        if (coupon.IsRedeemed)
        {
            return Results.Conflict(new ErrorResponse("Coupon already redeemed."));
        }

        await Task.Delay(TimeSpan.FromMilliseconds(100));

        var username = user.Username();
        await BalanceOps.CreditAsync(db, username, coupon.Credit);
        await db.Database.ExecuteSqlInterpolatedAsync($"UPDATE Coupons SET IsRedeemed = 1 WHERE Code = {request.Code}");

        var balance = await BalanceOps.GetBalanceAsync(db, username);
        return Results.Ok(new CouponRedeemResponse(coupon.Code, coupon.Credit, balance));
    }
}
