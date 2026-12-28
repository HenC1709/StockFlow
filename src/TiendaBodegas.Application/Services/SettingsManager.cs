using System.Globalization;
using System.IO;
using TiendaBodegas.Application.DTOs;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Enums;
using TiendaBodegas.Domain.Exceptions;
using TiendaBodegas.Domain.Interfaces;

namespace TiendaBodegas.Application.Services;

/// <summary>
/// Application service enforcing validation rules, currency price conversion, and persistence for <see cref="AppSettings"/>.
/// </summary>
public class SettingsManager : ISettingsService
{
    private readonly ISettingsRepository _settingsRepository;
    private readonly IProductRepository? _productRepository;
    private readonly IExchangeRateService? _exchangeRateService;
    private readonly IUnitOfWork? _unitOfWork;
    private readonly IStockMovementRepository? _movementRepository;
    private readonly IDispatchRepository? _dispatchRepository;
    private readonly IStoreCreditRepository? _storeCreditRepository;
    private readonly IAuthService? _authService;
    private readonly IDatabaseBackupService? _backupService;
    private readonly ICustomerCreditRepository? _customerCreditRepository;
    private readonly ISettingsRuntimeCoordinator _runtimeCoordinator;
    private readonly bool _allowLocalThemeMutation;

    /// <summary>
    /// Raised whenever settings are persisted successfully (delegated to the shared runtime coordinator).
    /// </summary>
    public event Action<AppSettings>? SettingsChanged
    {
        add => _runtimeCoordinator.SettingsChanged += value;
        remove => _runtimeCoordinator.SettingsChanged -= value;
    }

    /// <summary>
    /// Initializes a new instance of <see cref="SettingsManager"/>.
    /// </summary>
    public SettingsManager(
        ISettingsRepository settingsRepository,
        IProductRepository? productRepository = null,
        IExchangeRateService? exchangeRateService = null,
        IUnitOfWork? unitOfWork = null,
        IStockMovementRepository? movementRepository = null,
        IDispatchRepository? dispatchRepository = null,
        IStoreCreditRepository? storeCreditRepository = null,
        IAuthService? authService = null,
        IDatabaseBackupService? backupService = null,
        ICustomerCreditRepository? customerCreditRepository = null,
        ISettingsRuntimeCoordinator? runtimeCoordinator = null,
        bool allowLocalThemeMutation = true)
    {
        _settingsRepository = settingsRepository;
        _productRepository = productRepository;
        _exchangeRateService = exchangeRateService;
        _unitOfWork = unitOfWork;
        _movementRepository = movementRepository;
        _dispatchRepository = dispatchRepository;
        _storeCreditRepository = storeCreditRepository;
        _authService = authService;
        _backupService = backupService;
        _customerCreditRepository = customerCreditRepository;
        _runtimeCoordinator = runtimeCoordinator ?? new SettingsRuntimeCoordinator(backupService);
        _allowLocalThemeMutation = allowLocalThemeMutation;
    }

    private CancellationToken GetRestoreToken() => _runtimeCoordinator.GetRestoreToken();

    /// <summary>
    /// Retrieves the current application settings.
    /// </summary>
    public AppSettings GetSettings() => _settingsRepository.Get();

    /// <summary>
    /// Persists only the visual theme preference without modifying business configuration.
    /// Blocked in remote scopes so remote clients never alter the host desktop theme.
    /// </summary>
    public AppSettings UpdateThemeMode(string themeMode)
    {
        if (!_allowLocalThemeMutation)
            throw new InvalidOperationException("La preferencia de tema visual es local de cada equipo y no puede modificarse remotamente.");

        if (string.IsNullOrWhiteSpace(themeMode) || !ThemeModes.IsValid(themeMode.Trim()))
            throw new ArgumentException("El tema seleccionado no es válido.", nameof(themeMode));

        var settings = ExecuteInTransaction(() =>
        {
            _authService?.EnsureActiveSessionUser();
            _settingsRepository.SaveThemeMode(themeMode.Trim());
            return _settingsRepository.Get();
        });

        _runtimeCoordinator.PublishSettingsChanged(settings);
        return settings;
    }

    /// <summary>
    /// Validates preference inputs, persists them via <see cref="ISettingsRepository"/>, and notifies listeners.
    /// </summary>
    public AppSettings UpdateSettings(
        string businessName,
        string currencyCode,
        int defaultLowStockThreshold,
        string? themeMode = null,
        decimal? shippingBaseFee = null,
        decimal? shippingRatePerKm = null,
        decimal? shippingRatePerMinute = null,
        string? enabledPaymentMethods = null,
        decimal? addiCommissionPercent = null,
        decimal? sistecreditoCommissionPercent = null,
        CreditFeeMode? creditFeeMode = null) =>
        UpdateSettings(
            businessName,
            currencyCode,
            defaultLowStockThreshold,
            themeMode,
            shippingBaseFee,
            shippingRatePerKm,
            shippingRatePerMinute,
            enabledPaymentMethods,
            addiCommissionPercent,
            sistecreditoCommissionPercent,
            creditFeeMode,
            expectedVersion: null);

    public AppSettings UpdateSettings(
        string businessName,
        string currencyCode,
        int defaultLowStockThreshold,
        string? themeMode,
        decimal? shippingBaseFee,
        decimal? shippingRatePerKm,
        decimal? shippingRatePerMinute,
        string? enabledPaymentMethods,
        decimal? addiCommissionPercent,
        decimal? sistecreditoCommissionPercent,
        CreditFeeMode? creditFeeMode,
        int? expectedVersion)
    {
        RolePermissions.EnsureAuthorized(_authService, RolePermissions.CanManageSettings, "modificar la configuración del negocio");

        ValidateInputs(
            businessName,
            currencyCode,
            defaultLowStockThreshold,
            themeMode,
            shippingBaseFee,
            shippingRatePerKm,
            shippingRatePerMinute,
            enabledPaymentMethods,
            addiCommissionPercent,
            sistecreditoCommissionPercent);

        var targetCurrency = currencyCode.Trim().ToUpperInvariant();

        var settings = ExecuteInTransaction(() =>
        {
            RolePermissions.EnsureAuthorized(_authService, RolePermissions.CanManageSettings, "modificar la configuración del negocio");

            var current = _settingsRepository.Get();
            if (expectedVersion.HasValue && current.Version != expectedVersion.Value)
            {
                throw new ConcurrencyConflictException(
                    "La configuración comercial fue modificada por otra operación simultánea. Recargue los ajustes e intente nuevamente.",
                    entityType: "Settings",
                    entityId: "1",
                    expectedVersion: expectedVersion.Value,
                    currentVersion: current.Version);
            }

            var previousCurrency = current.CurrencyCode.Trim().ToUpperInvariant();
            if (!string.Equals(previousCurrency, targetCurrency, StringComparison.OrdinalIgnoreCase)
                && _exchangeRateService != null)
            {
                throw new InvalidOperationException(
                    "Para cambiar la moneda principal y convertir el catálogo y los registros financieros utilice UpdateSettingsAsync.");
            }

            current.Update(
                businessName,
                targetCurrency,
                defaultLowStockThreshold,
                _allowLocalThemeMutation ? themeMode : null,
                shippingBaseFee,
                shippingRatePerKm,
                shippingRatePerMinute,
                enabledPaymentMethods,
                addiCommissionPercent,
                sistecreditoCommissionPercent,
                creditFeeMode);
            _settingsRepository.Save(current);
            return current;
        });

        _runtimeCoordinator.PublishSettingsChanged(settings);
        return settings;
    }

    /// <summary>
    /// Validates preference inputs, converts all catalog product prices at the daily exchange rate when the currency changes,
    /// persists updates atomically, and notifies subscribed components.
    /// </summary>
    public Task<SettingsUpdateResult> UpdateSettingsAsync(
        string businessName,
        string currencyCode,
        int defaultLowStockThreshold,
        string? themeMode = null,
        CancellationToken cancellationToken = default,
        decimal? shippingBaseFee = null,
        decimal? shippingRatePerKm = null,
        decimal? shippingRatePerMinute = null,
        string? enabledPaymentMethods = null,
        decimal? addiCommissionPercent = null,
        decimal? sistecreditoCommissionPercent = null,
        CreditFeeMode? creditFeeMode = null,
        bool allowFallbackRate = false) =>
        UpdateSettingsAsync(
            businessName,
            currencyCode,
            defaultLowStockThreshold,
            themeMode,
            cancellationToken,
            shippingBaseFee,
            shippingRatePerKm,
            shippingRatePerMinute,
            enabledPaymentMethods,
            addiCommissionPercent,
            sistecreditoCommissionPercent,
            creditFeeMode,
            allowFallbackRate,
            expectedVersion: null);

    public async Task<SettingsUpdateResult> UpdateSettingsAsync(
        string businessName,
        string currencyCode,
        int defaultLowStockThreshold,
        string? themeMode,
        CancellationToken cancellationToken,
        decimal? shippingBaseFee,
        decimal? shippingRatePerKm,
        decimal? shippingRatePerMinute,
        string? enabledPaymentMethods,
        decimal? addiCommissionPercent,
        decimal? sistecreditoCommissionPercent,
        CreditFeeMode? creditFeeMode,
        bool allowFallbackRate,
        int? expectedVersion)
    {
        RolePermissions.EnsureAuthorized(_authService, RolePermissions.CanManageSettings, "modificar la configuración del negocio");

        ValidateInputs(
            businessName,
            currencyCode,
            defaultLowStockThreshold,
            themeMode,
            shippingBaseFee,
            shippingRatePerKm,
            shippingRatePerMinute,
            enabledPaymentMethods,
            addiCommissionPercent,
            sistecreditoCommissionPercent);

        var restoreGenerationBeforeAwait = _runtimeCoordinator.CurrentRestoreGeneration;
        var initialUserGuid = _authService?.CurrentUser?.UserGuid;
        var initialSettings = _settingsRepository.Get();
        if (expectedVersion.HasValue && initialSettings.Version != expectedVersion.Value)
        {
            throw new ConcurrencyConflictException(
                "La configuración comercial fue modificada por otra operación simultánea. Recargue los ajustes e intente nuevamente.",
                entityType: "Settings",
                entityId: "1",
                expectedVersion: expectedVersion.Value,
                currentVersion: initialSettings.Version);
        }

        var initialThemeMode = initialSettings.ThemeMode;
        var previousCurrency = initialSettings.CurrencyCode.Trim().ToUpperInvariant();
        var targetCurrency = currencyCode.Trim().ToUpperInvariant();
        var currencyChanged = !string.Equals(previousCurrency, targetCurrency, StringComparison.OrdinalIgnoreCase);

        ExchangeRateQuote? appliedQuote = null;
        if (currencyChanged && _exchangeRateService != null)
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, GetRestoreToken());
            appliedQuote = await _exchangeRateService.GetExchangeRateAsync(
                previousCurrency,
                targetCurrency,
                linkedCts.Token);

            if (appliedQuote.IsFallback && !allowFallbackRate)
            {
                throw new InvalidOperationException(
                    $"Sin conexión para consultar la tasa oficial ({previousCurrency} a {targetCurrency}). Confirme si desea aplicar la tasa de referencia local (1 {appliedQuote.FromCurrency} = {appliedQuote.Rate:0.######} {appliedQuote.ToCurrency}).");
            }

            if (!CurrencyFormatter.IsExchangeRateWithinSanityBounds(previousCurrency, targetCurrency, appliedQuote.Rate))
            {
                throw new InvalidOperationException(
                    $"La tasa de cambio recibida ({appliedQuote.Rate:0.######} {previousCurrency}/{targetCurrency}) está fuera del rango seguro permitido. Conversión cancelada.");
            }

            CreatePreventiveCurrencyBackupIfPossible(
                previousCurrency,
                targetCurrency,
                restoreGenerationBeforeAwait,
                initialUserGuid,
                cancellationToken);
        }

        // Persist catalog, historical financial records, shipping fees, and settings inside a single transaction.
        var result = ExecuteInTransaction(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (_runtimeCoordinator.CurrentRestoreGeneration != restoreGenerationBeforeAwait)
            {
                throw new OperationCanceledException(
                    "Se restauró una copia de seguridad mientras se guardaban los ajustes. Operación cancelada para proteger los datos restaurados.");
            }

            RolePermissions.EnsureAuthorized(_authService, RolePermissions.CanManageSettings, "modificar la configuración del negocio");
            if (initialUserGuid != _authService?.CurrentUser?.UserGuid)
            {
                throw new OperationCanceledException(
                    "La sesión activa cambió mientras se guardaban los ajustes. Operación cancelada.");
            }

            var settings = _settingsRepository.Get();
            if (expectedVersion.HasValue && settings.Version != expectedVersion.Value)
            {
                throw new ConcurrencyConflictException(
                    "La configuración comercial fue modificada por otra operación simultánea. Recargue los ajustes e intente nuevamente.",
                    entityType: "Settings",
                    entityId: "1",
                    expectedVersion: expectedVersion.Value,
                    currentVersion: settings.Version);
            }

            var currentCurrency = settings.CurrencyCode.Trim().ToUpperInvariant();
            if (currencyChanged && !string.Equals(currentCurrency, previousCurrency, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "La moneda base cambió mientras se consultaba la tasa de cambio. Intente guardar nuevamente.");
            }

            // Preserve host theme when invoked remotely or when a local theme toggle committed concurrently.
            var resolvedThemeMode = !_allowLocalThemeMutation
                ? null
                : !string.Equals(settings.ThemeMode, initialThemeMode, StringComparison.OrdinalIgnoreCase)
                    ? settings.ThemeMode
                    : themeMode;

            var convertedProductsCount = 0;
            var resolvedBaseFee = shippingBaseFee;
            var resolvedRatePerKm = shippingRatePerKm;
            var resolvedRatePerMinute = shippingRatePerMinute;

            if (currencyChanged && appliedQuote != null)
            {
                var decimalPlaces = string.Equals(targetCurrency, "COP", StringComparison.OrdinalIgnoreCase) ? 0 : 2;
                var products = _productRepository?.GetAll().ToList() ?? new List<Product>();
                var preConversionPricesByProductId = products.ToDictionary(
                    p => p.Id,
                    p => (p.PurchasePrice, p.SalePrice));

                if (_productRepository != null && products.Count > 0)
                {
                    foreach (var product in products)
                    {
                        product.ConvertPrices(appliedQuote.Rate, decimalPlaces);
                    }

                    _productRepository.UpdateRange(products);
                    convertedProductsCount = products.Count;
                }

                if (_movementRepository != null)
                {
                    var movements = _movementRepository.GetAll().ToList();
                    foreach (var movement in movements)
                    {
                        decimal? fallbackUnit = null;
                        if (!movement.UnitPrice.HasValue && preConversionPricesByProductId.TryGetValue(movement.ProductId, out var prePrices))
                        {
                            fallbackUnit = movement.MovementType == MovementType.Exit ? prePrices.SalePrice : prePrices.PurchasePrice;
                        }

                        movement.ConvertCurrency(appliedQuote.Rate, targetCurrency, decimalPlaces, fallbackUnit);
                    }

                    _movementRepository.UpdateCurrencyAmountsRange(movements);
                }

                if (_dispatchRepository != null)
                {
                    var dispatches = _dispatchRepository.GetAll().ToList();
                    foreach (var dispatch in dispatches)
                    {
                        dispatch.ConvertCurrency(appliedQuote.Rate, targetCurrency, decimalPlaces);
                    }

                    _dispatchRepository.UpdateCurrencyAmountsRange(dispatches);
                }

                if (_storeCreditRepository != null)
                {
                    var accounts = _storeCreditRepository.GetAllAccounts().ToList();
                    var payments = _storeCreditRepository.GetAllPayments().ToList();
                    foreach (var account in accounts)
                    {
                        account.ConvertCurrency(appliedQuote.Rate, targetCurrency, decimalPlaces);
                    }

                    foreach (var payment in payments)
                    {
                        payment.ConvertCurrency(appliedQuote.Rate, targetCurrency, decimalPlaces);
                    }

                    _storeCreditRepository.UpdateCurrencyAmountsRange(accounts, payments);
                }

                if (_customerCreditRepository != null)
                {
                    var creditLines = _customerCreditRepository.GetAllCreditLines().ToList();
                    foreach (var line in creditLines)
                    {
                        line.ConvertCurrency(appliedQuote.Rate, targetCurrency, decimalPlaces);
                    }

                    // Convert only pending requests; resolved requests stay immutable as historical evidence.
                    var pendingRequests = _customerCreditRepository.GetRequests(CreditRequestStatus.Pending).ToList();
                    foreach (var pendingRequest in pendingRequests)
                    {
                        pendingRequest.ConvertCurrency(appliedQuote.Rate, targetCurrency, decimalPlaces);
                    }

                    var saleItems = _customerCreditRepository.GetAllSaleItems().ToList();
                    foreach (var item in saleItems)
                    {
                        item.ConvertCurrency(appliedQuote.Rate, decimalPlaces);
                    }

                    _customerCreditRepository.UpdateCurrencyAmountsRange(creditLines, pendingRequests, saleItems);
                }

                resolvedBaseFee = ConvertUneditedShippingFee(shippingBaseFee, settings.ShippingBaseFee, appliedQuote.Rate, decimalPlaces);
                resolvedRatePerKm = ConvertUneditedShippingFee(shippingRatePerKm, settings.ShippingRatePerKm, appliedQuote.Rate, decimalPlaces);
                resolvedRatePerMinute = ConvertUneditedShippingFee(shippingRatePerMinute, settings.ShippingRatePerMinute, appliedQuote.Rate, decimalPlaces);
            }

            settings.Update(
                businessName,
                targetCurrency,
                defaultLowStockThreshold,
                resolvedThemeMode,
                resolvedBaseFee,
                resolvedRatePerKm,
                resolvedRatePerMinute,
                enabledPaymentMethods,
                addiCommissionPercent,
                sistecreditoCommissionPercent,
                creditFeeMode);
            _settingsRepository.Save(settings);

            return new SettingsUpdateResult(
                settings,
                CurrencyConverted: currencyChanged && appliedQuote != null,
                AppliedQuote: appliedQuote,
                ConvertedProductsCount: convertedProductsCount);
        });

        _runtimeCoordinator.PublishSettingsChanged(result.Settings);
        return result;
    }

    private static decimal? ConvertUneditedShippingFee(
        decimal? requestedValue,
        decimal existingValue,
        decimal exchangeRate,
        int decimalPlaces)
    {
        var shouldConvert = !requestedValue.HasValue || requestedValue.Value == existingValue;
        if (!shouldConvert)
            return requestedValue;

        if (existingValue <= 0m)
            return requestedValue ?? existingValue;

        return Math.Round(existingValue * exchangeRate, decimalPlaces, MidpointRounding.AwayFromZero);
    }

    private void CreatePreventiveCurrencyBackupIfPossible(
        string previousCurrency,
        string targetCurrency,
        long restoreGenerationBeforeAwait,
        Guid? initialUserGuid,
        CancellationToken cancellationToken)
    {
        if (_backupService == null
            || string.IsNullOrWhiteSpace(_backupService.ActiveDataDirectory)
            || string.IsNullOrWhiteSpace(_backupService.ActiveDatabasePath)
            || !File.Exists(_backupService.ActiveDatabasePath))
        {
            return;
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (_runtimeCoordinator.CurrentRestoreGeneration != restoreGenerationBeforeAwait)
        {
            throw new OperationCanceledException(
                "Se restauró una copia de seguridad mientras se guardaban los ajustes. Operación cancelada para proteger los datos restaurados.");
        }

        RolePermissions.EnsureAuthorized(_authService, RolePermissions.CanManageSettings, "modificar la configuración del negocio");
        if (initialUserGuid != _authService?.CurrentUser?.UserGuid)
        {
            throw new OperationCanceledException(
                "La sesión activa cambió mientras se guardaban los ajustes. Operación cancelada.");
        }

        var timestamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        var backupPath = Path.Combine(
            _backupService.ActiveDataDirectory,
            "backups",
            $"pre-currency-{previousCurrency}-{targetCurrency}-{timestamp}.db");
        _backupService.CreateBackup(backupPath);
    }

    private T ExecuteInTransaction<T>(Func<T> work) =>
        _unitOfWork != null ? _unitOfWork.ExecuteInTransaction(work) : work();

    private static void ValidateInputs(
        string businessName,
        string currencyCode,
        int defaultLowStockThreshold,
        string? themeMode = null,
        decimal? shippingBaseFee = null,
        decimal? shippingRatePerKm = null,
        decimal? shippingRatePerMinute = null,
        string? enabledPaymentMethods = null,
        decimal? addiCommissionPercent = null,
        decimal? sistecreditoCommissionPercent = null)
    {
        if (themeMode != null && !ThemeModes.IsValid(themeMode.Trim()))
            throw new ArgumentException("El tema seleccionado no es válido.", nameof(themeMode));

        if (string.IsNullOrWhiteSpace(businessName))
            throw new ArgumentException("El nombre del negocio o almacén es obligatorio.", nameof(businessName));

        if (!CurrencyFormatter.IsSupportedCurrency(currencyCode))
            throw new ArgumentException("La moneda seleccionada no es válida.", nameof(currencyCode));

        if (defaultLowStockThreshold < 0)
            throw new ArgumentOutOfRangeException(nameof(defaultLowStockThreshold), "El umbral de bajo stock no puede ser negativo.");

        if (shippingBaseFee is < 0m || shippingRatePerKm is < 0m || shippingRatePerMinute is < 0m)
            throw new ArgumentOutOfRangeException(nameof(shippingBaseFee), "Las tarifas de envío no pueden ser negativas.");

        if (enabledPaymentMethods != null)
        {
            var validTokens = enabledPaymentMethods
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Any(t => Enum.TryParse<PaymentMethodType>(t, ignoreCase: true, out _));

            if (!validTokens)
                throw new ArgumentException("Debe mantener al menos un medio de pago habilitado.", nameof(enabledPaymentMethods));
        }

        if (addiCommissionPercent is < 0m or > 100m)
            throw new ArgumentOutOfRangeException(nameof(addiCommissionPercent), "La comisión de Addi debe estar entre 0% y 100%.");

        if (sistecreditoCommissionPercent is < 0m or > 100m)
            throw new ArgumentOutOfRangeException(nameof(sistecreditoCommissionPercent), "La comisión de Sistecrédito debe estar entre 0% y 100%.");
    }
}

