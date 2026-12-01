namespace OwaspLab.Api.Slices.A10_ExceptionalConditions;

public sealed class TransferLimitExceededException(decimal amount, decimal limit)
    : Exception($"Transfer amount {amount} exceeds the limit of {limit}.");

/// <summary>Per-transfer limit check. It can be told to simulate an outage of the (imaginary) limit service.</summary>
public sealed class TransferLimitChecker
{
    public const decimal Limit = 500m;

    public void CheckLimit(decimal amount, bool simulateOutage)
    {
        if (simulateOutage)
        {
            throw new InvalidOperationException("Limit service unavailable (simulated outage).");
        }

        if (amount > Limit)
        {
            throw new TransferLimitExceededException(amount, Limit);
        }
    }
}
