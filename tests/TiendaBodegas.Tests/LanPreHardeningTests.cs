using System.IO;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using TiendaBodegas.Application.DTOs;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Application.Services;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Enums;
using TiendaBodegas.Domain.Interfaces;
using TiendaBodegas.Infrastructure.Persistence;
using TiendaBodegas.Infrastructure.Persistence.Sqlite;
using TiendaBodegas.Infrastructure.Persistence.Sqlite.Repositories;
using TiendaBodegas.UI;
using Xunit;

namespace TiendaBodegas.Tests;

/// <summary>
/// Real-SQLite verification suite for E8.4 Batch 0 local pre-LAN hardening:
/// network-storage blocking (LAN-002), transactional session revocation (LAN-003),
/// local write atomicity (LAN-006), and commercial concurrency guards (LAN-005).
/// </summary>
public sealed class LanPreHardeningTests : IDisposable
{
    private readonly string _tempDirectory;

    public LanPreHardeningTests()
    {
        _tempDirectory = Path.Combine(Path.GetTempPath(), "StockFlowLanLote0_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDirectory);
    }

    [Theory]
    [InlineData(@"\\SERVIDOR\StockFlowData")]
    [InlineData(@"//SERVIDOR/StockFlowData")]
    [InlineData(@"\\?\UNC\SERVIDOR\StockFlowData")]
    [InlineData(@"file://servidor/StockFlowData")]
    public void OperationalStorageGuard_RejectsUncAndRemotePaths_BeforeOpeningSqlite(string remotePath)
    {
        var startupResolution = App.ResolveStartupDataDirectory(["--data-dir", remotePath]);
        Assert.False(startupResolution.IsValid);
        Assert.Null(startupResolution.CustomDataDirectory);

        Assert.False(AppDataPaths.TryValidateLocalOperationalDirectory(remotePath, out _, out var error));
        Assert.Contains("red", error, StringComparison.OrdinalIgnoreCase);

        Assert.Throws<InvalidOperationException>(() => AppDataPaths.EnsureLocalOperationalDirectory(remotePath));
        Assert.Throws<InvalidOperationException>(() => new SqliteDataContext(remotePath));
    }

    [Fact]
    public void OperationalStorageGuard_RejectsMappedNetworkDrivesAndRemoteLinkTargets_WhileAcceptingLocalDirectories()
    {
        var localDir = Path.Combine(_tempDirectory, "local-valid-db");

        // 1. Mapped network drive rejected via verifiable DriveType probe.
        var networkDriveValid = AppDataPaths.TryValidateLocalOperationalDirectory(
            @"Z:\StockFlowData",
            out _,
            out var networkDriveError,
            driveTypeResolver: _ => DriveType.Network);
        Assert.False(networkDriveValid);
        Assert.Contains("unidad de red", networkDriveError, StringComparison.OrdinalIgnoreCase);

        // 2. Local directory whose symlink/junction resolves to a UNC share is rejected.
        var remoteLinkValid = AppDataPaths.TryValidateLocalOperationalDirectory(
            localDir,
            out _,
            out var remoteLinkError,
            driveTypeResolver: _ => DriveType.Fixed,
            linkTargetResolver: path => string.Equals(path, localDir, StringComparison.OrdinalIgnoreCase)
                ? @"\\PC-ANFITRION\StockFlow"
                : null);
        Assert.False(remoteLinkValid);
        Assert.Contains("remoto", remoteLinkError, StringComparison.OrdinalIgnoreCase);

        // 3. Local directory resolving via symlink to a mapped network drive is also rejected.
        var mappedLinkValid = AppDataPaths.TryValidateLocalOperationalDirectory(
            localDir,
            out _,
            out _,
            driveTypeResolver: root => root.StartsWith("Z:", StringComparison.OrdinalIgnoreCase)
                ? DriveType.Network
                : DriveType.Fixed,
            linkTargetResolver: path => string.Equals(path, localDir, StringComparison.OrdinalIgnoreCase)
                ? @"Z:\SharedStockFlow"
                : null);
        Assert.False(mappedLinkValid);

        // 4. Genuine local custom directory is accepted across startup resolution, mutex, and SQLite.
        var startupResolution = App.ResolveStartupDataDirectory(["--data-dir", localDir]);
        Assert.True(startupResolution.IsValid);
        Assert.Equal(Path.GetFullPath(localDir), startupResolution.CustomDataDirectory);

        using var mutex = App.AcquireDataDirectoryMutex(localDir, out var createdNew);
        Assert.True(createdNew);

        using var context = new SqliteDataContext(localDir);
        context.InitializeSchema();
        Assert.True(File.Exists(context.DatabasePath));
    }

    [Fact]
    public void DeactivatedEmployee_CannotPerformAnyCommercialWrite_AndLeavesZeroPersistedChanges()
    {
        var dbDir = Path.Combine(_tempDirectory, "session-revocation");
        Directory.CreateDirectory(dbDir);

        using var ownerSp = BuildProvider(dbDir);
        var ownerAuth = ownerSp.GetRequiredService<IAuthService>();
        var ownerUsers = ownerSp.GetRequiredService<IUserService>();
        var ownerCatalog = ownerSp.GetRequiredService<ICatalogService>();
        var ownerInventory = ownerSp.GetRequiredService<IInventoryService>();
        var ownerDispatches = ownerSp.GetRequiredService<IDispatchService>();
        var ownerCredits = ownerSp.GetRequiredService<IStoreCreditService>();

        ownerAuth.RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var seller = ownerUsers.CreateUser("vendedor1", "Ana Vendedora", "ClaveSegura1!");

        var product = ownerCatalog.CreateProduct("Café 500g", "SKU-REV-01", "Alimentos", null, 5m, 15m, minStock: 2);
        ownerInventory.RegisterEntry(product.Id, 20, "Stock inicial");

        var approvedDispatch = ownerDispatches.CreatePendingDispatch(new CreateDispatchRequest(
            product.Id, 1, "Cliente Envío", "Calle 1", DispatchPaymentMethod.CashOnDelivery));
        ownerDispatches.ApproveDispatch(approvedDispatch.Id, "Aprobado");

        var credit = ownerCredits.CreateManualCredit(new CreateStoreCreditRequest(
            "Cliente Cartera", 100m, "Fiado prueba", CustomerDocument: "CC 1020304050"));

        // Second provider simulates an already-open Seller session on the same database.
        using var sellerSp = BuildProvider(dbDir);
        var sellerAuth = sellerSp.GetRequiredService<IAuthService>();
        sellerAuth.Login("vendedor1", "ClaveSegura1!");
        Assert.NotNull(sellerAuth.CurrentUser);

        // Owner deactivates the seller account while the seller session is open.
        ownerUsers.SetActive(seller.Id, false);

        var stockBefore = ownerInventory.GetTotalStockByProduct(product.Id);
        var movementsBefore = ownerSp.GetRequiredService<IStockMovementRepository>().GetAll().Count();
        var dispatchesBefore = ownerDispatches.GetDispatches().Count();
        var paymentsBefore = ownerCredits.GetPayments(credit.Id).Count;
        var closuresBefore = ownerSp.GetRequiredService<ICashClosureRepository>().GetAll().Count();

        // Every subsequent mutating attempt from the revoked seller session must be rejected and persist nothing.
        Assert.Throws<InvalidOperationException>(() =>
            sellerSp.GetRequiredService<IInventoryService>().RegisterMovement(new StockMovementRequest(
                product.Id, MovementType.Exit, 1, "Venta tras desactivación", PaymentMethodType.Cash)));
        Assert.Null(sellerAuth.CurrentUser);

        // Even if another stale session instance still holds CurrentUser in memory, every service rejects it.
        AssertRevokedCallRejected(dbDir, seller, sp =>
            sp.GetRequiredService<IInventoryService>().AdjustStockQuick(product.Id, -1, "Ajuste bloqueado"));
        AssertRevokedCallRejected(dbDir, seller, sp =>
            sp.GetRequiredService<IDispatchService>().CreatePendingDispatch(new CreateDispatchRequest(
                product.Id, 1, "Bloqueado", "Calle 2", DispatchPaymentMethod.CashOnDelivery)));
        AssertRevokedCallRejected(dbDir, seller, sp =>
            sp.GetRequiredService<IDispatchService>().RegisterDispatchCollection(approvedDispatch.Id));
        AssertRevokedCallRejected(dbDir, seller, sp =>
            sp.GetRequiredService<IStoreCreditService>().RegisterPayment(new RegisterStoreCreditPaymentRequest(
                credit.Id, 20m, PaymentMethodType.Cash)));
        AssertRevokedCallRejected(dbDir, seller, sp =>
            sp.GetRequiredService<ICashClosureService>().RegisterClosure(new RegisterCashClosureRequest(
                seller.UserGuid, DateTime.Today, DateTime.Now, 0m, 0m)));
        AssertRevokedCallRejected(dbDir, seller, sp =>
            sp.GetRequiredService<ICustomerCreditService>().RegisterOrUpdateCustomer(new RegisterCustomerRequest(
                "Cliente Bloqueado", CustomerDocumentType.Cc, "1099887755")));

        // Verify zero mutations occurred in SQLite after revocation.
        Assert.Equal(stockBefore, ownerInventory.GetTotalStockByProduct(product.Id));
        Assert.Equal(movementsBefore, ownerSp.GetRequiredService<IStockMovementRepository>().GetAll().Count());
        Assert.Equal(dispatchesBefore, ownerDispatches.GetDispatches().Count());
        Assert.Equal(paymentsBefore, ownerCredits.GetPayments(credit.Id).Count);
        Assert.Equal(closuresBefore, ownerSp.GetRequiredService<ICashClosureRepository>().GetAll().Count());
        Assert.False(ownerDispatches.GetDispatches().Single(d => d.Id == approvedDispatch.Id).IsCollected);
    }

    [Fact]
    public async Task ConcurrentSales_OnLastAvailableUnit_AllowExactlyOneSaleAndZeroNegativeStock()
    {
        var dbDir = Path.Combine(_tempDirectory, "last-unit-race");
        Directory.CreateDirectory(dbDir);

        using var setupSp = BuildProvider(dbDir);
        setupSp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("admin", "Dueño", "AdminSegura1!");
        setupSp.GetRequiredService<IUserService>().CreateUser("sellerA", "Vendedor A", "ClaveSegura1!");
        setupSp.GetRequiredService<IUserService>().CreateUser("sellerB", "Vendedor B", "ClaveSegura1!");

        var product = setupSp.GetRequiredService<ICatalogService>()
            .CreateProduct("Último Filtro", "SKU-LAST-1", "Hogar", null, 10m, 25m, minStock: 1);
        setupSp.GetRequiredService<IInventoryService>().RegisterEntry(product.Id, 1, "Stock inicial");

        using var spA = BuildProvider(dbDir);
        spA.GetRequiredService<IAuthService>().Login("sellerA", "ClaveSegura1!");
        using var spB = BuildProvider(dbDir);
        spB.GetRequiredService<IAuthService>().Login("sellerB", "ClaveSegura1!");

        using var gate = new ManualResetEventSlim(false);
        var tasks = new[] { spA, spB }.Select((sp, idx) => Task.Run(() =>
        {
            gate.Wait();
            try
            {
                sp.GetRequiredService<IInventoryService>().RegisterMovement(new StockMovementRequest(
                    product.Id, MovementType.Exit, 1, $"Venta concurrente #{idx + 1}", PaymentMethodType.Cash));
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        })).ToArray();

        gate.Set();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r));
        Assert.Equal(1, results.Count(r => !r));
        Assert.Equal(0, setupSp.GetRequiredService<IInventoryService>().GetTotalStockByProduct(product.Id));
        var exits = setupSp.GetRequiredService<IStockMovementRepository>()
            .GetByProductId(product.Id)
            .Where(m => m.MovementType == MovementType.Exit)
            .ToList();
        Assert.Single(exits);
    }

    [Fact]
    public async Task ConcurrentCashClosures_RejectOverlapForSameEmployee_AndAllowDistinctEmployeesInParallel()
    {
        var dbDir = Path.Combine(_tempDirectory, "closures-race");
        Directory.CreateDirectory(dbDir);

        using var setupSp = BuildProvider(dbDir);
        setupSp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("admin", "Dueño", "AdminSegura1!");
        var sellerA = setupSp.GetRequiredService<IUserService>().CreateUser("empA", "Empleado A", "ClaveSegura1!");
        var sellerB = setupSp.GetRequiredService<IUserService>().CreateUser("empB", "Empleado B", "ClaveSegura1!");
        var product = setupSp.GetRequiredService<ICatalogService>()
            .CreateProduct("Azúcar 1kg", "SKU-CLS-1", "Alimentos", null, 3m, 10m, minStock: 1);
        setupSp.GetRequiredService<IInventoryService>().RegisterEntry(product.Id, 20, "Stock inicial");

        var periodStart = DateTime.Now.AddMinutes(-1);

        using var spA1 = BuildProvider(dbDir);
        spA1.GetRequiredService<IAuthService>().Login("empA", "ClaveSegura1!");
        spA1.GetRequiredService<IInventoryService>().RegisterMovement(new StockMovementRequest(
            product.Id, MovementType.Exit, 2, "Venta A", PaymentMethodType.Cash));

        using var spA2 = BuildProvider(dbDir);
        spA2.GetRequiredService<IAuthService>().Login("empA", "ClaveSegura1!");

        using var spB = BuildProvider(dbDir);
        spB.GetRequiredService<IAuthService>().Login("empB", "ClaveSegura1!");
        spB.GetRequiredService<IInventoryService>().RegisterMovement(new StockMovementRequest(
            product.Id, MovementType.Exit, 3, "Venta B", PaymentMethodType.Cash));

        Thread.Sleep(25);
        var periodEnd = DateTime.Now;

        // 1. Two overlapping closures for Employee A + one valid closure for Employee B running simultaneously.
        using var gate = new ManualResetEventSlim(false);
        var taskA1 = Task.Run(() => TryRegisterClosure(gate, spA1, sellerA.UserGuid, periodStart, periodEnd, 20m));
        var taskA2 = Task.Run(() => TryRegisterClosure(gate, spA2, sellerA.UserGuid, periodStart, periodEnd, 20m));
        var taskB = Task.Run(() => TryRegisterClosure(gate, spB, sellerB.UserGuid, periodStart, periodEnd, 30m));

        gate.Set();
        var resultsA = await Task.WhenAll(taskA1, taskA2);
        var resultB = await taskB;

        Assert.Equal(1, resultsA.Count(r => r));
        Assert.Equal(1, resultsA.Count(r => !r));
        Assert.True(resultB);

        var closureRepo = setupSp.GetRequiredService<ICashClosureRepository>();
        var closuresA = closureRepo.GetAll(sellerA.UserGuid).ToList();
        var closuresB = closureRepo.GetAll(sellerB.UserGuid).ToList();
        Assert.Single(closuresA);
        Assert.Equal(20m, closuresA[0].CashSalesAmount);
        Assert.Single(closuresB);
        Assert.Equal(30m, closuresB[0].CashSalesAmount);
    }

    [Fact]
    public async Task ConcurrentDispatchTransitions_PreventInvalidOverwriteAndDoubleStockRestore()
    {
        var dbDir = Path.Combine(_tempDirectory, "dispatch-transitions-race");
        Directory.CreateDirectory(dbDir);

        using var setupSp = BuildProvider(dbDir);
        setupSp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("admin", "Dueño", "AdminSegura1!");
        var product = setupSp.GetRequiredService<ICatalogService>()
            .CreateProduct("Arroz 5kg", "SKU-DSP-RACE", "Alimentos", null, 10m, 20m, minStock: 1);
        setupSp.GetRequiredService<IInventoryService>().RegisterEntry(product.Id, 10, "Stock inicial");

        var order = setupSp.GetRequiredService<IDispatchService>().CreatePendingDispatch(new CreateDispatchRequest(
            product.Id, 3, "Cliente Carrera", "Calle 9", DispatchPaymentMethod.CashOnDelivery));
        Assert.Equal(7, setupSp.GetRequiredService<IInventoryService>().GetTotalStockByProduct(product.Id));

        // Race ApproveDispatch vs StopDispatch on the same PendingReview order across two independent providers.
        using var sp1 = BuildProvider(dbDir);
        sp1.GetRequiredService<IAuthService>().Login("admin", "AdminSegura1!");
        using var sp2 = BuildProvider(dbDir);
        sp2.GetRequiredService<IAuthService>().Login("admin", "AdminSegura1!");

        using var gate = new ManualResetEventSlim(false);
        var approveTask = Task.Run(() =>
        {
            gate.Wait();
            try
            {
                sp1.GetRequiredService<IDispatchService>().ApproveDispatch(order.Id, "Aprobado");
                return "Approved";
            }
            catch (InvalidOperationException)
            {
                return "Rejected";
            }
        });
        var stopTask = Task.Run(() =>
        {
            gate.Wait();
            try
            {
                sp2.GetRequiredService<IDispatchService>().StopDispatch(order.Id, "Detenido");
                return "Stopped";
            }
            catch (InvalidOperationException)
            {
                return "Rejected";
            }
        });

        gate.Set();
        var outcomes = await Task.WhenAll(approveTask, stopTask);

        // Notice: Approve -> Stop is a valid sequential transition if Approve commits strictly before Stop begins;
        // Stop -> Approve is invalid so Approve must reject. In all cases, final status and stock must be 100% consistent
        // and stock can NEVER exceed initial 10 (no double restoration).
        var finalOrder = setupSp.GetRequiredService<IDispatchService>().GetDispatches().Single(d => d.Id == order.Id);
        var finalStock = setupSp.GetRequiredService<IInventoryService>().GetTotalStockByProduct(product.Id);

        if (finalOrder.Status == DispatchStatus.Stopped)
        {
            Assert.True(finalOrder.StockRestored);
            Assert.Equal(10, finalStock);
        }
        else
        {
            Assert.Equal(DispatchStatus.Approved, finalOrder.Status);
            Assert.False(finalOrder.StockRestored);
            Assert.Equal(7, finalStock);
        }

        // Now race two identical StopDispatch calls on an Approved order -> exactly 1 succeeds and stock restores once.
        var order2 = setupSp.GetRequiredService<IDispatchService>().CreatePendingDispatch(new CreateDispatchRequest(
            product.Id, 2, "Cliente Stop Doble", "Calle 10", DispatchPaymentMethod.CashOnDelivery));
        setupSp.GetRequiredService<IDispatchService>().ApproveDispatch(order2.Id, "Aprobado");
        var stockBeforeDoubleStop = setupSp.GetRequiredService<IInventoryService>().GetTotalStockByProduct(product.Id);

        using var stopGate = new ManualResetEventSlim(false);
        var doubleStopTasks = new[] { sp1, sp2 }.Select((sp, idx) => Task.Run(() =>
        {
            stopGate.Wait();
            try
            {
                sp.GetRequiredService<IDispatchService>().StopDispatch(order2.Id, $"Stop #{idx + 1}");
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        })).ToArray();

        stopGate.Set();
        var stopResults = await Task.WhenAll(doubleStopTasks);
        Assert.Equal(1, stopResults.Count(r => r));
        Assert.Equal(1, stopResults.Count(r => !r));
        Assert.Equal(stockBeforeDoubleStop + 2, setupSp.GetRequiredService<IInventoryService>().GetTotalStockByProduct(product.Id));
    }

    [Fact]
    public void CompositeDispatchStop_RollsBackCompletely_WhenIntermediateStockRestoreWriteFails()
    {
        var dbDir = Path.Combine(_tempDirectory, "composite-rollback");
        Directory.CreateDirectory(dbDir);

        using var context = new SqliteDataContext(dbDir);
        context.InitializeSchema();
        var uow = new SqliteUnitOfWork(context);
        var productRepo = new SqliteProductRepository(context);
        var movementRepo = new SqliteStockMovementRepository(context);
        var dispatchRepo = new SqliteDispatchRepository(context);
        var settingsRepo = new SqliteSettingsRepository(context);
        var settingsManager = new SettingsManager(settingsRepo, productRepo, unitOfWork: uow);

        var product = new Product("Aceite 900ml", "SKU-RB-01", "Alimentos", null, 5m, 12m, minStock: 1);
        productRepo.Add(product);
        movementRepo.Add(new StockMovement(product.Id, 10, MovementType.Entry, "Stock inicial"));

        var normalDispatchMgr = new DispatchManager(dispatchRepo, productRepo, movementRepo, settingsManager, unitOfWork: uow);
        var created = normalDispatchMgr.CreatePendingDispatch(new CreateDispatchRequest(
            product.Id, 4, "Cliente Rollback", "Calle 5", DispatchPaymentMethod.CashOnDelivery));
        normalDispatchMgr.ApproveDispatch(created.Id, "Aprobado");

        Assert.Equal(6, movementRepo.GetStockSumByProductId(product.Id));

        // Inject a failure during the intermediate stock restoration write inside StopDispatch.
        var faultyMovementRepo = new FailOnNextAddStockMovementRepository(movementRepo);
        var faultyDispatchMgr = new DispatchManager(dispatchRepo, productRepo, faultyMovementRepo, settingsManager, unitOfWork: uow);

        Assert.Throws<IOException>(() => faultyDispatchMgr.StopDispatch(created.Id, "Fallo simulado al reintegrar"));

        // Transaction rolled back: dispatch must remain Approved (StockRestored=false) and stock must stay 6.
        var reloaded = dispatchRepo.GetById(created.Id)!;
        Assert.Equal(DispatchStatus.Approved, reloaded.Status);
        Assert.False(reloaded.StockRestored);
        Assert.Equal(6, movementRepo.GetStockSumByProductId(product.Id));
    }

    private static bool TryRegisterClosure(
        ManualResetEventSlim gate,
        ServiceProvider sp,
        Guid employeeGuid,
        DateTime periodStart,
        DateTime periodEnd,
        decimal countedCash)
    {
        gate.Wait();
        try
        {
            sp.GetRequiredService<ICashClosureService>().RegisterClosure(new RegisterCashClosureRequest(
                employeeGuid, periodStart, periodEnd, OpeningFloat: 0m, CountedCash: countedCash, Notes: "Cierre concurrente"));
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static void AssertRevokedCallRejected(string dbDir, User seller, Action<ServiceProvider> action)
    {
        // Re-activate temporarily to open a valid session, then deactivate from DB directly so CurrentUser stays stale in memory.
        using var sp = BuildProvider(dbDir);
        var userRepo = sp.GetRequiredService<IUserRepository>();
        var dbSeller = userRepo.GetByGuid(seller.UserGuid)!;
        dbSeller.SetActive(true);
        userRepo.Update(dbSeller);

        var auth = sp.GetRequiredService<IAuthService>();
        auth.Login(seller.Username, "ClaveSegura1!");
        Assert.NotNull(auth.CurrentUser);

        dbSeller.SetActive(false);
        userRepo.Update(dbSeller);

        Assert.Throws<InvalidOperationException>(() => action(sp));
        Assert.Null(auth.CurrentUser);
    }

    private static ServiceProvider BuildProvider(string dbDir)
    {
        var services = new ServiceCollection();
        services.AddTiendaBodegasServices(dbDir);
        services.AddOfflineTestExchangeRates();
        var provider = services.BuildServiceProvider();
        provider.GetRequiredService<SqliteDataContext>().InitializeSchema();
        return provider;
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDirectory))
            Directory.Delete(_tempDirectory, recursive: true);
    }

    private sealed class FailOnNextAddStockMovementRepository : IStockMovementRepository
    {
        private readonly IStockMovementRepository _inner;
        private bool _armed = true;

        public FailOnNextAddStockMovementRepository(IStockMovementRepository inner) => _inner = inner;

        public IEnumerable<StockMovement> GetAll() => _inner.GetAll();
        public StockMovement? GetById(int id) => _inner.GetById(id);
        public IEnumerable<StockMovement> GetByProductId(int productId) => _inner.GetByProductId(productId);
        public IEnumerable<StockMovement> GetByMovementType(MovementType movementType) => _inner.GetByMovementType(movementType);
        public int GetStockSumByProductId(int productId) => _inner.GetStockSumByProductId(productId);
        public IReadOnlyDictionary<int, int> GetStockSumsByProduct() => _inner.GetStockSumsByProduct();
        public void UpdateCurrencyAmountsRange(IEnumerable<StockMovement> movements) => _inner.UpdateCurrencyAmountsRange(movements);
        public void Delete(int id) => _inner.Delete(id);

        public void Add(StockMovement entity)
        {
            if (_armed)
            {
                _armed = false;
                throw new IOException("Fallo intermedio simulado al persistir movimiento de reintegro.");
            }

            _inner.Add(entity);
        }
    }
}
