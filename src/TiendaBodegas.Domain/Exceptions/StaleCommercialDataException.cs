namespace TiendaBodegas.Domain.Exceptions;

/// <summary>
/// Describes a catalog product or combo whose price, version, or availability changed before confirmation.
/// </summary>
public sealed record StaleCommercialItemDetail(
    int ProductId,
    string ProductName,
    bool IsCombo,
    decimal? ExpectedUnitPrice,
    decimal? CurrentUnitPrice,
    int? ExpectedVersion,
    int? CurrentVersion);

/// <summary>
/// Raised when catalog prices, combo recipes, financing rates, or currency changed between preview and confirmation.
/// </summary>
public sealed class StaleCommercialDataException : ConcurrencyConflictException
{
    public IReadOnlyList<StaleCommercialItemDetail> ChangedItems { get; }
    public decimal? ExpectedFinancingRatePercent { get; }
    public decimal? CurrentFinancingRatePercent { get; }
    public string? ExpectedCurrencyCode { get; }
    public string? CurrentCurrencyCode { get; }

    public StaleCommercialDataException(
        string message,
        IReadOnlyList<StaleCommercialItemDetail>? changedItems = null,
        decimal? expectedFinancingRatePercent = null,
        decimal? currentFinancingRatePercent = null,
        string? expectedCurrencyCode = null,
        string? currentCurrencyCode = null,
        string entityType = "CommercialData",
        string entityId = "",
        int? expectedVersion = null,
        int? currentVersion = null)
        : base(message, entityType, entityId, expectedVersion, currentVersion)
    {
        ChangedItems = changedItems ?? Array.Empty<StaleCommercialItemDetail>();
        ExpectedFinancingRatePercent = expectedFinancingRatePercent;
        CurrentFinancingRatePercent = currentFinancingRatePercent;
        ExpectedCurrencyCode = expectedCurrencyCode;
        CurrentCurrencyCode = currentCurrencyCode;
    }
}
