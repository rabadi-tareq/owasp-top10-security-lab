using Microsoft.Extensions.Compliance.Classification;
using Microsoft.Extensions.Compliance.Redaction;

namespace OwaspLab.Api.Common;

/// <summary>Lab data-classification taxonomy used with <c>Microsoft.Extensions.Compliance.Redaction</c>.</summary>
public static class LabTaxonomy
{
    public const string Name = "OwaspLab";

    public static DataClassification SensitiveData { get; } = new(Name, nameof(SensitiveData));
}

/// <summary>Marks a value as sensitive; such values must pass through <see cref="LogRedaction"/> before being logged.</summary>
[AttributeUsage(AttributeTargets.Parameter | AttributeTargets.Property | AttributeTargets.Field)]
public sealed class SensitiveDataAttribute() : DataClassificationAttribute(LabTaxonomy.SensitiveData);

/// <summary>Replaces the whole value with a constant marker.</summary>
public sealed class MarkerRedactor : Redactor
{
    public const string Marker = "[REDACTED]";

    public override int GetRedactedLength(ReadOnlySpan<char> input) => Marker.Length;

    public override int Redact(ReadOnlySpan<char> source, Span<char> destination)
    {
        Marker.AsSpan().CopyTo(destination);
        return Marker.Length;
    }
}

public sealed class LogRedaction(IRedactorProvider redactors)
{
    public string Redact(string? value) =>
        string.IsNullOrEmpty(value) ? "" : redactors.GetRedactor(LabTaxonomy.SensitiveData).Redact(value);

    /// <summary>Neutralises log-forging characters (CR, LF and other control characters).</summary>
    public static string Sanitize(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "";
        }

        return string.Create(value.Length, value, static (span, src) =>
        {
            for (var i = 0; i < src.Length; i++)
            {
                span[i] = char.IsControl(src[i]) ? '_' : src[i];
            }
        });
    }
}

public static class RedactionServiceExtensions
{
    public static IServiceCollection AddLabRedaction(this IServiceCollection services)
    {
        services.AddRedaction(builder => builder.SetRedactor<MarkerRedactor>(new DataClassificationSet(LabTaxonomy.SensitiveData)));
        services.AddSingleton<LogRedaction>();
        return services;
    }
}
