using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace OwaspLab.Api.Common;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Invoice> Invoices => Set<Invoice>();
    public DbSet<Coupon> Coupons => Set<Coupon>();
    public DbSet<Product> Products => Set<Product>();
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Account> Accounts => Set<Account>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // Money is stored as integer cents so SQL arithmetic (atomic UPDATE ... SET Balance = Balance + x) is exact on SQLite.
        var cents = new ValueConverter<decimal, long>(
            v => (long)Math.Round(v * 100m, MidpointRounding.AwayFromZero),
            v => v / 100m);

        modelBuilder.Entity<User>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => x.Username).IsUnique();
            e.Property(x => x.Balance).HasConversion(cents);
        });

        modelBuilder.Entity<Invoice>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Amount).HasConversion(cents);
        });

        modelBuilder.Entity<Coupon>(e =>
        {
            e.HasKey(x => x.Code);
            e.Property(x => x.Credit).HasConversion(cents);
        });

        modelBuilder.Entity<Product>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Price).HasConversion(cents);
        });

        modelBuilder.Entity<Order>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.UnitPrice).HasConversion(cents);
            e.Property(x => x.Total).HasConversion(cents);
        });

        modelBuilder.Entity<Account>(e =>
        {
            e.HasKey(x => x.Id);
            e.HasIndex(x => new { x.Mode, x.Username }).IsUnique();
        });
    }
}
