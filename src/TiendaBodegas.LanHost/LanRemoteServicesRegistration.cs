using Microsoft.Extensions.DependencyInjection;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Application.Services;
using TiendaBodegas.Domain.Interfaces;
using TiendaBodegas.Infrastructure.Persistence.Sqlite;

namespace TiendaBodegas.LanHost;

/// <summary>
/// Registers the isolated remote-request DI graph sharing host-owned thread-safe singletons by instance
/// (so remote scope or provider disposal never disposes host-owned infrastructure) while resolving
/// <see cref="RemoteRequestAuthService"/> and all identity-dependent Application managers as Scoped (B4, C6).
/// </summary>
public static class LanRemoteServicesRegistration
{
    public static IServiceCollection AddTiendaBodegasRemoteRequestServices(
        this IServiceCollection remoteServices,
        IServiceProvider hostRootProvider)
    {
        ArgumentNullException.ThrowIfNull(remoteServices);
        ArgumentNullException.ThrowIfNull(hostRootProvider);

        // Register shared host-owned singletons via instance overloads so the remote container never owns their disposal.
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<SqliteDataContext>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IUnitOfWork>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IAppLogger>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IDatabaseBackupService>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IProofStorageService>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<ISettingsRuntimeCoordinator>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<ISessionRevocationSink>());
        var secVersionStore = hostRootProvider.GetService<IUserSecurityVersionStore>();
        if (secVersionStore != null)
            remoteServices.AddSingleton(secVersionStore);
        var restoreCoordinator = hostRootProvider.GetService<DatabaseRestoreCoordinator>();
        if (restoreCoordinator != null)
        {
            remoteServices.AddSingleton(restoreCoordinator);
            remoteServices.AddSingleton<IDatabaseRestoreCoordinator>(restoreCoordinator);
        }
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<ICredentialAuthenticator>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IPasswordHasher>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IExchangeRateService>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IQrSigningKeyProvider>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IQrCodeService>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IBarcodeService>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IBarcodeDecoder>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IQrDecoder>());

        // Stateless thread-safe SQLite repositories shared across local and remote scopes.
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<ISupplierRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IProductRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IStockMovementRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IProductModificationRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IMarketComboRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IDispatchRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IStoreCreditRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<ICustomerCreditRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<ICashClosureRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<ISettingsRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IIdempotencyRepository>());
        remoteServices.AddSingleton(hostRootProvider.GetRequiredService<IUserRepository>());

        // Per-request Scoped identity and identity-dependent Application managers (zero shared mutable session state).
        remoteServices.AddScoped<RemoteRequestAuthService>();
        remoteServices.AddScoped<IAuthService>(sp => sp.GetRequiredService<RemoteRequestAuthService>());
        remoteServices.AddScoped<IUserService, UserManagementManager>();
        remoteServices.AddScoped<IInventoryService, InventoryManager>();
        remoteServices.AddScoped<ICatalogService, CatalogManager>();
        remoteServices.AddScoped<IDispatchService, DispatchManager>();
        remoteServices.AddScoped<IStoreCreditService, StoreCreditManager>();
        remoteServices.AddScoped<ICustomerCreditService, CustomerCreditManager>();
        remoteServices.AddScoped<ICashClosureService, CashClosureManager>();
        remoteServices.AddScoped<IEmployeeAuditService, EmployeeAuditManager>();
        remoteServices.AddScoped<ISettingsService>(sp => new SettingsManager(
            sp.GetRequiredService<ISettingsRepository>(),
            sp.GetRequiredService<IProductRepository>(),
            sp.GetRequiredService<IExchangeRateService>(),
            sp.GetRequiredService<IUnitOfWork>(),
            sp.GetRequiredService<IStockMovementRepository>(),
            sp.GetRequiredService<IDispatchRepository>(),
            sp.GetRequiredService<IStoreCreditRepository>(),
            sp.GetRequiredService<IAuthService>(),
            sp.GetRequiredService<IDatabaseBackupService>(),
            sp.GetRequiredService<ICustomerCreditRepository>(),
            sp.GetRequiredService<ISettingsRuntimeCoordinator>(),
            allowLocalThemeMutation: false));
        remoteServices.AddScoped<IQrScannerService, QrScannerManager>();
        remoteServices.AddScoped<IBarcodeScannerService, BarcodeScannerManager>();

        return remoteServices;
    }

    public static ServiceProvider CreateRemoteRequestServiceProvider(
        IServiceProvider hostRootProvider,
        bool validateScopes = true)
    {
        var remoteServices = new ServiceCollection();
        remoteServices.AddTiendaBodegasRemoteRequestServices(hostRootProvider);
        return remoteServices.BuildServiceProvider(new ServiceProviderOptions
        {
            ValidateScopes = validateScopes,
            ValidateOnBuild = validateScopes
        });
    }
}
