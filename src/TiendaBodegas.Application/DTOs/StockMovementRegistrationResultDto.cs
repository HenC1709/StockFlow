using TiendaBodegas.Domain.Enums;

namespace TiendaBodegas.Application.DTOs;

/// <summary>
/// Confirmed registration snapshot returned when persisting a stock entry, sale exit, or manual exit.
/// </summary>
public sealed record StockMovementRegistrationResultDto(
    int MovementId,
    int ProductId,
    string ProductSku,
    string ProductName,
    MovementType MovementType,
    int Quantity,
    decimal UnitPrice,
    decimal TotalAmount,
    decimal NetAmount,
    PaymentMethodType PaymentMethod,
    string CurrencyCode,
    DateTime Date,
    int? StoreCreditAccountId = null);
