using System.IO;
using System.Threading;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using TiendaBodegas.Application.DTOs;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Application.Services;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Enums;
using TiendaBodegas.Domain.Interfaces;
using TiendaBodegas.Infrastructure.Persistence.Sqlite;
using TiendaBodegas.Infrastructure.Persistence.Sqlite.Repositories;
using TiendaBodegas.UI;
using Xunit;

namespace TiendaBodegas.Tests;

/// <summary>
/// Real-SQLite, DI-scope-validated, and deterministic concurrency tests for E8.4 Batch 2 Phase B:
/// credential authentication separated from local WPF session, scoped remote identity isolation,
/// revocation notifications and L2-D05 race protection, and SettingsManager UI/theme isolation.
/// Note: these tests validate DI scopes in-process; live Kestrel HTTP requests and token stores remain in Phase C.
/// </summary>
[Collection(WpfStaticStateCollection.Name)]
public sealed class LanIdentityIsolationAndLifetimesTests : IDisposable
{
    private readonly string _tempRoot;

    public LanIdentityIsolationAndLifetimesTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "StockFlowLanLote2B_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public void CredentialAuthenticator_PreservesLocalSession_AndSharesLockoutWithLocalLogin()
    {
        var dir = CreateSubDir("auth-split-lockout");
        using var hostProvider = BuildHostProvider(dir);
        var auth = hostProvider.GetRequiredService<IAuthService>();
        var users = hostProvider.GetRequiredService<IUserService>();
        var authenticator = hostProvider.GetRequiredService<ICredentialAuthenticator>();

        // 1. Local login works without regressions and preserves recovery key and remembered username.
        var owner = auth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        auth.SetRememberedUsername("owner");
        var emp = users.CreateUser("empleado1", "Empleado Uno", "EmpPass123!", UserRole.Seller);

        var sessionChanges = 0;
        auth.CurrentUserChanged += _ => Interlocked.Increment(ref sessionChanges);

        // 2. Remote credential authentication succeeds without mutating local CurrentUser, event, remembered user, or recovery key.
        var remoteAuthResult = authenticator.AuthenticateCredentials("empleado1", "EmpPass123!");
        Assert.Equal(emp.UserGuid, remoteAuthResult.User.UserGuid);
        Assert.False(string.IsNullOrWhiteSpace(remoteAuthResult.PasswordHashFingerprint));
        Assert.Equal(owner.UserGuid, auth.CurrentUser!.UserGuid);
        Assert.Equal(0, sessionChanges);
        Assert.Equal("owner", auth.GetRememberedUsername());

        // 3. Invalid remote credential authentication never signs out or modifies local owner session.
        Assert.Throws<InvalidOperationException>(() => authenticator.AuthenticateCredentials("empleado1", "WrongPass1!"));
        Assert.Throws<InvalidOperationException>(() => authenticator.AuthenticateCredentials("ghost", "WrongPass1!"));
        Assert.Equal(owner.UserGuid, auth.CurrentUser!.UserGuid);
        Assert.Equal(0, sessionChanges);

        // Remote credential authentication never consumed the initial recovery key.
        Assert.False(string.IsNullOrWhiteSpace(auth.ConsumePendingRecoveryKey()));

        // 4. Shared lockout across remote and local attempts: 2 more remote failures (total 3) + 2 local failures = 5 -> locked.
        Assert.Throws<InvalidOperationException>(() => authenticator.AuthenticateCredentials("empleado1", "WrongPass2!"));
        Assert.Throws<InvalidOperationException>(() => authenticator.AuthenticateCredentials("empleado1", "WrongPass3!"));

        auth.Logout();
        Assert.Throws<InvalidOperationException>(() => auth.Login("empleado1", "WrongPass4!"));
        var lockEx = Assert.Throws<InvalidOperationException>(() => auth.Login("empleado1", "WrongPass5!"));
        Assert.Contains("bloqueada", lockEx.Message, StringComparison.OrdinalIgnoreCase);

        // Remote authenticator also honors the shared persisted lockout even with the correct password.
        var remoteLockEx = Assert.Throws<InvalidOperationException>(() => authenticator.AuthenticateCredentials("empleado1", "EmpPass123!"));
        Assert.Contains("bloqueada", remoteLockEx.Message, StringComparison.OrdinalIgnoreCase);

        // Local owner login still succeeds cleanly after remote failures.
        var reloggedOwner = auth.Login("owner", "OwnerPass1!");
        Assert.Equal(owner.UserGuid, reloggedOwner.UserGuid);
    }

    [Fact]
    public async Task ConcurrentLocalOwnerAndTwoRemoteEmployees_MaintainStrictIdentityAttributionPermissionsAndAudit()
    {
        var dir = CreateSubDir("multi-actor-isolation");
        using var hostProvider = BuildHostProvider(dir);
        using var remoteProvider = DependencyInjection.CreateRemoteRequestServiceProvider(hostProvider, validateScopes: true);

        var localAuth = hostProvider.GetRequiredService<IAuthService>();
        var localUsers = hostProvider.GetRequiredService<IUserService>();
        var authenticator = hostProvider.GetRequiredService<ICredentialAuthenticator>();
        var localCatalog = hostProvider.GetRequiredService<ICatalogService>();
        var localInventory = hostProvider.GetRequiredService<IInventoryService>();
        var localSettings = hostProvider.GetRequiredService<ISettingsService>();
        var localCustomerCredit = hostProvider.GetRequiredService<ICustomerCreditService>();
        var localAudit = hostProvider.GetRequiredService<IEmployeeAuditService>();

        var owner = localAuth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        var empA = localUsers.CreateUser("empA", "Empleado A", "EmpPassA1!", UserRole.Seller);
        var empB = localUsers.CreateUser("empB", "Empleado B", "EmpPassB1!", UserRole.Seller);

        await localSettings.UpdateSettingsAsync("Bodega LAN", "COP", 5);
        var prod = localCatalog.CreateProduct("Arroz 1kg", "SKU-B2-1", "Granos", null, 3_000m, 5_000m, 2);
        localInventory.RegisterInitialStock(prod.Id, 50);

        var customer = localCustomerCredit.RegisterOrUpdateCustomer(
            new RegisterCustomerRequest("Cliente Credito", CustomerDocumentType.Cc, "1020304050", "3000000000"));

        var authA = authenticator.AuthenticateCredentials("empA", "EmpPassA1!");
        var authB = authenticator.AuthenticateCredentials("empB", "EmpPassB1!");
        var authOwner = authenticator.AuthenticateCredentials("owner", "OwnerPass1!");

        // Execute Owner (local), EmpA (remote scope 1), and EmpB (remote scope 2) concurrently with a deterministic barrier.
        using var barrier = new Barrier(3);
        var taskOwner = Task.Run(() =>
        {
            barrier.SignalAndWait();
            return localInventory.RegisterMovementWithResult(new StockMovementRequest(
                prod.Id,
                MovementType.Exit,
                1,
                "Venta local propietario",
                PaymentMethodType.Cash,
                ExpectedUnitPrice: 5_000m,
                ExpectedProductVersion: 1,
                ExpectedCurrencyCode: "COP",
                OperationId: "op-owner-sale"));
        });

        var taskEmpA = Task.Run(() =>
        {
            using var scopeA = remoteProvider.CreateScope();
            var remoteAuthA = scopeA.ServiceProvider.GetRequiredService<RemoteRequestAuthService>();
            remoteAuthA.InitializeFromValidatedSession(new ServerValidatedSessionActor(authA.User.UserGuid, authA.PasswordHashFingerprint, "sess-A"));

            // Re-initialization and local-only desktop methods are strictly forbidden on RemoteRequestAuthService.
            Assert.Throws<InvalidOperationException>(() =>
                remoteAuthA.InitializeFromValidatedSession(new ServerValidatedSessionActor(authB.User.UserGuid, authB.PasswordHashFingerprint, "sess-B")));
            Assert.Throws<NotSupportedException>(() => remoteAuthA.Login("empB", "EmpPassB1!"));
            Assert.Throws<NotSupportedException>(() => remoteAuthA.Logout());
            Assert.Throws<NotSupportedException>(() => remoteAuthA.GetRememberedUsername());
            Assert.Throws<NotSupportedException>(() => remoteAuthA.SetRememberedUsername("empA"));
            Assert.Throws<NotSupportedException>(() => remoteAuthA.CurrentUserChanged += _ => { });

            barrier.SignalAndWait();
            var invA = scopeA.ServiceProvider.GetRequiredService<IInventoryService>();
            var saleA = invA.RegisterMovementWithResult(new StockMovementRequest(
                prod.Id,
                MovementType.Exit,
                2,
                "Venta remota A",
                PaymentMethodType.Cash,
                ExpectedUnitPrice: 5_000m,
                ExpectedProductVersion: 1,
                ExpectedCurrencyCode: "COP",
                OperationId: "op-empa-sale"));

            var closureA = scopeA.ServiceProvider.GetRequiredService<ICashClosureService>()
                .RegisterClosure(new RegisterCashClosureRequest(
                    EmployeeGuid: null,
                    PeriodStart: DateTime.Now.AddHours(-1),
                    PeriodEnd: DateTime.Now,
                    OpeningFloat: 0m,
                    CountedCash: 10_000m,
                    Notes: "Cierre A",
                    OperationId: "op-empa-closure"));

            Assert.Equal(empA.UserGuid, closureA.EmployeeGuid);
            Assert.Equal(empA.UserGuid, scopeA.ServiceProvider.GetRequiredService<IAuthService>().CurrentUser!.UserGuid);
            return saleA;
        });

        var taskEmpB = Task.Run(() =>
        {
            using var scopeB = remoteProvider.CreateScope();
            var remoteAuthB = scopeB.ServiceProvider.GetRequiredService<RemoteRequestAuthService>();
            remoteAuthB.InitializeFromValidatedSession(new ServerValidatedSessionActor(authB.User.UserGuid, authB.PasswordHashFingerprint, "sess-B"));

            barrier.SignalAndWait();
            var invB = scopeB.ServiceProvider.GetRequiredService<IInventoryService>();
            var saleB = invB.RegisterMovementWithResult(new StockMovementRequest(
                prod.Id,
                MovementType.Exit,
                3,
                "Venta remota B",
                PaymentMethodType.Cash,
                ExpectedUnitPrice: 5_000m,
                ExpectedProductVersion: 1,
                ExpectedCurrencyCode: "COP",
                OperationId: "op-empb-sale"));

            var closureB = scopeB.ServiceProvider.GetRequiredService<ICashClosureService>()
                .RegisterClosure(new RegisterCashClosureRequest(
                    EmployeeGuid: null,
                    PeriodStart: DateTime.Now.AddHours(-1),
                    PeriodEnd: DateTime.Now,
                    OpeningFloat: 0m,
                    CountedCash: 15_000m,
                    Notes: "Cierre B",
                    OperationId: "op-empb-closure"));

            Assert.Equal(empB.UserGuid, closureB.EmployeeGuid);
            Assert.Equal(empB.UserGuid, scopeB.ServiceProvider.GetRequiredService<IAuthService>().CurrentUser!.UserGuid);
            return saleB;
        });

        await Task.WhenAll(taskOwner, taskEmpA, taskEmpB);

        // Local owner session was never overwritten or disturbed.
        Assert.Equal(owner.UserGuid, localAuth.CurrentUser!.UserGuid);
        Assert.Equal(44, localInventory.GetTotalStockByProduct(prod.Id));

        // Verify exact actor attribution in StockMovements, IdempotencyRecords, and EmployeeAuditManager.
        var idemRepo = hostProvider.GetRequiredService<IIdempotencyRepository>();
        Assert.Equal(owner.UserGuid.ToString("D"), idemRepo.Get(IdempotencyOperationTypes.InventorySaleExit, "op-owner-sale")!.ActorGuid);
        Assert.Equal(empA.UserGuid.ToString("D"), idemRepo.Get(IdempotencyOperationTypes.InventorySaleExit, "op-empa-sale")!.ActorGuid);
        Assert.Equal(empB.UserGuid.ToString("D"), idemRepo.Get(IdempotencyOperationTypes.InventorySaleExit, "op-empb-sale")!.ActorGuid);

        var auditSummaries = localAudit.GetEmployeeAuditSummaries();
        Assert.Equal(1, auditSummaries.First(s => s.UserGuid == owner.UserGuid).SalesUnits);
        Assert.Equal(2, auditSummaries.First(s => s.UserGuid == empA.UserGuid).SalesUnits);
        Assert.Equal(3, auditSummaries.First(s => s.UserGuid == empB.UserGuid).SalesUnits);

        // Owner-exclusive credit governance is rejected for Seller.
        using (var scopeEmp = remoteProvider.CreateScope())
        {
            scopeEmp.ServiceProvider.GetRequiredService<RemoteRequestAuthService>()
                .InitializeFromValidatedSession(new ServerValidatedSessionActor(authA.User.UserGuid, authA.PasswordHashFingerprint, "sess-A2"));
            var creditSvc = scopeEmp.ServiceProvider.GetRequiredService<ICustomerCreditService>();
            Assert.Throws<InvalidOperationException>(() =>
                creditSvc.OwnerSetCreditLimit(new OwnerSetCreditLimitCommand(customer.CustomerId, 200_000m, "No autorizado")));
        }

        // Actual owner succeeds cleanly.
        var authorizedLine = localCustomerCredit.OwnerSetCreditLimit(new OwnerSetCreditLimitCommand(customer.CustomerId, 200_000m, "Cupo titular"));
        Assert.Equal(200_000m, authorizedLine.ApprovedLimit);

        // Demote Administrator to delegated non-owner (IsOwner = 0, respecting UX_Users_SingleAdmin) and verify remote scope rejects owner-only governance.
        using (var conn = hostProvider.GetRequiredService<SqliteDataContext>().CreateOpenConnection())
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "UPDATE Users SET IsOwner = 0 WHERE Id = @Id;";
            cmd.Parameters.AddWithValue("@Id", owner.Id);
            cmd.ExecuteNonQuery();
        }

        using (var scopeDelegated = remoteProvider.CreateScope())
        {
            scopeDelegated.ServiceProvider.GetRequiredService<RemoteRequestAuthService>()
                .InitializeFromValidatedSession(new ServerValidatedSessionActor(authOwner.User.UserGuid, authOwner.PasswordHashFingerprint, "sess-Del"));
            var creditSvc = scopeDelegated.ServiceProvider.GetRequiredService<ICustomerCreditService>();
            var ownerEx = Assert.Throws<InvalidOperationException>(() =>
                creditSvc.OwnerSetCreditLimit(new OwnerSetCreditLimitCommand(customer.CustomerId, 300_000m, "Delegado no es propietario")));
            Assert.Contains("propietario", ownerEx.Message, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void RemoteRevalidation_EnforcesDeactivationPasswordResetLivePermissions_AndBlocksIdempotentReplayAfterAuthorizationLoss()
    {
        var dir = CreateSubDir("remote-revalidation");
        using var hostProvider = BuildHostProvider(dir);
        using var remoteProvider = DependencyInjection.CreateRemoteRequestServiceProvider(hostProvider, validateScopes: true);

        var localAuth = hostProvider.GetRequiredService<IAuthService>();
        var localUsers = hostProvider.GetRequiredService<IUserService>();
        var authenticator = hostProvider.GetRequiredService<ICredentialAuthenticator>();
        var catalog = hostProvider.GetRequiredService<ICatalogService>();
        var inventory = hostProvider.GetRequiredService<IInventoryService>();

        var owner = localAuth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        var empA = localUsers.CreateUser("empA", "Empleado A", "EmpPassA1!", UserRole.Seller);
        var empB = localUsers.CreateUser("empB", "Empleado B", "EmpPassB1!", UserRole.Seller);
        var prod = catalog.CreateProduct("Cafe 250g", "SKU-REV-1", "Bebidas", null, 5m, 10m, 1);
        inventory.RegisterInitialStock(prod.Id, 20);

        var authA = authenticator.AuthenticateCredentials("empA", "EmpPassA1!");
        var authB = authenticator.AuthenticateCredentials("empB", "EmpPassB1!");

        // 1. EmpA confirms an idempotent sale, then is deactivated -> replay MUST be rejected before returning snapshot.
        using (var scopeA = remoteProvider.CreateScope())
        {
            var remoteAuthA = scopeA.ServiceProvider.GetRequiredService<RemoteRequestAuthService>();
            remoteAuthA.InitializeFromValidatedSession(new ServerValidatedSessionActor(authA.User.UserGuid, authA.PasswordHashFingerprint, "sess-A"));
            var invA = scopeA.ServiceProvider.GetRequiredService<IInventoryService>();

            var saleReq = new StockMovementRequest(prod.Id, MovementType.Exit, 1, "Venta A", PaymentMethodType.Cash, OperationId: "op-rev-replay");
            var first = invA.RegisterMovementWithResult(saleReq);
            Assert.True(first.MovementId > 0);

            localUsers.SetActive(empA.Id, false);

            var inactiveEx = Assert.Throws<InvalidOperationException>(() => invA.RegisterMovementWithResult(saleReq));
            Assert.Contains("no está activa", inactiveEx.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(owner.UserGuid, localAuth.CurrentUser!.UserGuid);
        }

        // 2. EmpB has password reset -> existing session scope MUST be rejected on revalidation.
        using (var scopeB = remoteProvider.CreateScope())
        {
            var remoteAuthB = scopeB.ServiceProvider.GetRequiredService<RemoteRequestAuthService>();
            remoteAuthB.InitializeFromValidatedSession(new ServerValidatedSessionActor(authB.User.UserGuid, authB.PasswordHashFingerprint, "sess-B"));

            localUsers.ResetPassword(empB.Id, "NuevaPass99!");

            var credEx = Assert.Throws<InvalidOperationException>(() => remoteAuthB.EnsureActiveSessionUser());
            Assert.Contains("credenciales", credEx.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(remoteAuthB.RevalidateCurrentSession());
        }

        // 3. Live role/permission update is enforced immediately, including blocking idempotent replay of an admin operation after losing role.
        var authOwner = authenticator.AuthenticateCredentials("owner", "OwnerPass1!");

        using (var scopeAdmin = remoteProvider.CreateScope())
        {
            var remoteAuthAdmin = scopeAdmin.ServiceProvider.GetRequiredService<RemoteRequestAuthService>();
            remoteAuthAdmin.InitializeFromValidatedSession(new ServerValidatedSessionActor(authOwner.User.UserGuid, authOwner.PasswordHashFingerprint, "sess-T"));
            var remoteCatalog = scopeAdmin.ServiceProvider.GetRequiredService<ICatalogService>();

            var created = remoteCatalog.CreateProduct("Te Verde", "SKU-TEMP-1", "Bebidas", null, 2m, 4m, 1, operationId: "op-admin-create");
            Assert.True(created.Id > 0);

            // Demote role directly in SQLite to Seller; replaying the admin operation must fail authorization before recovery.
            using (var conn = hostProvider.GetRequiredService<SqliteDataContext>().CreateOpenConnection())
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "UPDATE Users SET Role = @Role WHERE Id = @Id;";
                cmd.Parameters.AddWithValue("@Role", (int)UserRole.Seller);
                cmd.Parameters.AddWithValue("@Id", owner.Id);
                cmd.ExecuteNonQuery();
            }

            var permEx = Assert.Throws<InvalidOperationException>(() =>
                remoteCatalog.CreateProduct("Te Verde", "SKU-TEMP-1", "Bebidas", null, 2m, 4m, 1, operationId: "op-admin-create"));
            Assert.Contains("administrador", permEx.Message, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void DeterministicSecurityRaces_PreventStaleLoginEmission_AndEmitRevocationsOnlyAfterCommit()
    {
        var dir = CreateSubDir("l2d05-races");
        using var context = new SqliteDataContext(dir);
        context.InitializeSchema();
        var uow = new SqliteUnitOfWork(context);
        var userRepo = new SqliteUserRepository(context);
        var realHasher = new Pbkdf2PasswordHasher();
        var syncHasher = new SynchronizedPasswordHasher(realHasher);
        var tracker = new SecurityRevisionTracker();
        var recordedEvents = new List<SessionRevocationNotification>();
        tracker.SetHandlers(n =>
        {
            lock (recordedEvents)
                recordedEvents.Add(n);
        });

        var auth = new AuthManager(userRepo, syncHasher, dir, unitOfWork: uow, revocationSink: tracker);
        var owner = auth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        var recoveryKey = auth.ConsumePendingRecoveryKey()!;
        var empA = auth.CreateUser("empRaceA", "Empleado Race A", "RacePassA1!", UserRole.Seller);
        var empB = auth.CreateUser("empRaceB", "Empleado Race B", "RacePassB1!", UserRole.Seller);

        // Race 1 (L2-D05): Authentication PBKDF2 in progress while owner deactivates empRaceA.
        syncHasher.ArmPauseForTargetHash(empA.PasswordHash);
        var loginTaskA = Task.Run(() => auth.AuthenticateCredentials("empRaceA", "RacePassA1!"));
        Assert.True(syncHasher.WaitUntilVerifyEntered(TimeSpan.FromSeconds(5)));

        auth.SetActive(empA.Id, false);
        syncHasher.ReleaseVerify();

        var deactivatedRaceEx = Assert.Throws<InvalidOperationException>(() => loginTaskA.GetAwaiter().GetResult());
        Assert.Contains("desactivada", deactivatedRaceEx.Message, StringComparison.OrdinalIgnoreCase);

        // Race 2 (L2-D05): Authentication PBKDF2 in progress with old password while owner resets empRaceB's password.
        syncHasher.ArmPauseForTargetHash(empB.PasswordHash);
        var loginTaskB = Task.Run(() => auth.AuthenticateCredentials("empRaceB", "RacePassB1!"));
        Assert.True(syncHasher.WaitUntilVerifyEntered(TimeSpan.FromSeconds(5)));

        auth.ResetPassword(empB.Id, "NewRacePassB2!");
        syncHasher.ReleaseVerify();

        var resetRaceEx = Assert.Throws<InvalidOperationException>(() => loginTaskB.GetAwaiter().GetResult());
        Assert.Contains("incorrectos", resetRaceEx.Message, StringComparison.OrdinalIgnoreCase);

        // Race 3 (L2-D05): Post-authentication security revision guard blocks session issuance after concurrent revocation.
        var empC = auth.CreateUser("empRaceC", "Empleado Race C", "RacePassC1!", UserRole.Seller);
        var authResultC = auth.AuthenticateCredentials("empRaceC", "RacePassC1!");
        auth.SetActive(empC.Id, false);
        var sessionIssued = tracker.TryExecuteIfRevisionMatches(empC.UserGuid, authResultC.SecurityRevision, () => { });
        Assert.False(sessionIssued);

        // Admin recovery password reset emits AdminRecoveryPasswordReset notification after commit.
        var rotatedKey = auth.ResetAdminPasswordWithRecoveryKey("owner", recoveryKey, "NewOwnerPass2!");
        Assert.False(string.IsNullOrWhiteSpace(rotatedKey));

        lock (recordedEvents)
        {
            Assert.Contains(recordedEvents, e => e.UserGuid == empA.UserGuid && e.Reason == SessionRevocationReason.UserDeactivated);
            Assert.Contains(recordedEvents, e => e.UserGuid == empB.UserGuid && e.Reason == SessionRevocationReason.PasswordReset);
            Assert.Contains(recordedEvents, e => e.UserGuid == empC.UserGuid && e.Reason == SessionRevocationReason.UserDeactivated);
            Assert.Contains(recordedEvents, e => e.UserGuid == owner.UserGuid && e.Reason == SessionRevocationReason.AdminRecoveryPasswordReset);
        }

        // Rollback / rejected security mutation MUST NOT fire any revocation notification.
        var countBeforeRollback = recordedEvents.Count;
        Assert.Throws<InvalidOperationException>(() => auth.SetActive(owner.Id, false));
        Assert.Equal(countBeforeRollback, recordedEvents.Count);

        // Simulated persistence failure inside transaction also emits zero notifications.
        var failingRepo = new FailingUpdateUserRepository(userRepo);
        var rollbackTracker = new SecurityRevisionTracker();
        var rollbackNotifications = 0;
        rollbackTracker.SetHandlers(_ => Interlocked.Increment(ref rollbackNotifications));
        var failingAuth = new AuthManager(failingRepo, realHasher, dir, unitOfWork: uow, revocationSink: rollbackTracker);
        failingAuth.Login("owner", "NewOwnerPass2!");
        Assert.Throws<IOException>(() => failingAuth.ResetPassword(empB.Id, "AnotherPass9!"));
        Assert.Equal(0, rollbackNotifications);

        // Sink exception after commit MUST NOT convert the committed change into an exception/rollback.
        var throwingSink = new ThrowingRevocationSink();
        var resilientAuth = new AuthManager(userRepo, realHasher, dir, unitOfWork: uow, revocationSink: throwingSink);
        resilientAuth.Login("owner", "NewOwnerPass2!");
        resilientAuth.ResetPassword(empB.Id, "CommittedPass9!");
        Assert.True(realHasher.Verify("CommittedPass9!", userRepo.GetById(empB.Id)!.PasswordHash));
    }

    [Fact]
    public void RemoteScopes_EnforceValidateScopes_PreserveHostInfrastructure_IsolateSettingsAndTheme_AndDispatchToWpfUiThread()
    {
        var dir = CreateSubDir("scopes-settings-wpf");
        using var hostProvider = BuildHostProvider(dir);
        var hostAuth = hostProvider.GetRequiredService<IAuthService>();
        var hostSettings = hostProvider.GetRequiredService<ISettingsService>();
        var hostCoordinator = hostProvider.GetRequiredService<ISettingsRuntimeCoordinator>();
        var hostSqlite = hostProvider.GetRequiredService<SqliteDataContext>();
        var hostInventory = hostProvider.GetRequiredService<IInventoryService>();
        var hostCatalog = hostProvider.GetRequiredService<ICatalogService>();
        var authenticator = hostProvider.GetRequiredService<ICredentialAuthenticator>();

        var owner = hostAuth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        hostSettings.UpdateThemeMode(ThemeModes.Dark);
        Assert.Equal(ThemeModes.Dark, hostSettings.GetSettings().ThemeMode);

        var ownerCreds = authenticator.AuthenticateCredentials("owner", "OwnerPass1!");

        // 1. ValidateScopes=true rejects resolving Scoped services from the remote root provider.
        using (var remoteProvider = DependencyInjection.CreateRemoteRequestServiceProvider(hostProvider, validateScopes: true))
        {
            Assert.Throws<InvalidOperationException>(() => remoteProvider.GetRequiredService<IAuthService>());
            Assert.Throws<InvalidOperationException>(() => remoteProvider.GetRequiredService<IInventoryService>());
            Assert.Throws<InvalidOperationException>(() => remoteProvider.GetRequiredService<ISettingsService>());

            // 2. Creating and disposing multiple remote scopes does not accumulate DatabaseRestored subscriptions
            // and never disposes shared host singletons.
            for (var i = 0; i < 15; i++)
            {
                using var scope = remoteProvider.CreateScope();
                var remoteSettings = scope.ServiceProvider.GetRequiredService<ISettingsService>();
                Assert.Equal(ThemeModes.Dark, remoteSettings.GetSettings().ThemeMode);
            }

            // 3. Remote SettingsManager blocks UpdateThemeMode and preserves host ThemeMode on commercial updates.
            using (var scope = remoteProvider.CreateScope())
            {
                scope.ServiceProvider.GetRequiredService<RemoteRequestAuthService>()
                    .InitializeFromValidatedSession(new ServerValidatedSessionActor(ownerCreds.User.UserGuid, ownerCreds.PasswordHashFingerprint, "sess-owner"));
                var remoteSettings = scope.ServiceProvider.GetRequiredService<ISettingsService>();

                Assert.Throws<InvalidOperationException>(() => remoteSettings.UpdateThemeMode(ThemeModes.Light));

                var updated = remoteSettings.UpdateSettings(
                    businessName: "Bodega Remota",
                    currencyCode: hostSettings.GetSettings().CurrencyCode,
                    defaultLowStockThreshold: 7,
                    themeMode: ThemeModes.Light);

                Assert.Equal("Bodega Remota", updated.BusinessName);
                Assert.Equal(ThemeModes.Dark, updated.ThemeMode);
                Assert.Equal(ThemeModes.Dark, hostSettings.GetSettings().ThemeMode);
            }
        }

        // 4. After disposing the entire remote ServiceProvider, host SQLite/coordinator/services remain fully operational.
        var createdAfterRemoteDispose = hostCatalog.CreateProduct("Sal 500g", "SKU-POST-DISP", "Despensa", null, 1m, 2m, 1);
        hostInventory.RegisterInitialStock(createdAfterRemoteDispose.Id, 5);
        Assert.Equal(5, hostInventory.GetTotalStockByProduct(createdAfterRemoteDispose.Id));
        Assert.Equal(Enumerable.Range(1, 30).ToArray(), SqliteSchemaMigrator.GetAppliedVersions(hostSqlite).ToArray());

        // 5. Coordinator keeps exactly 1 DatabaseRestored subscription regardless of how many SettingsManager instances existed.
        var backupDouble = new TriggerableBackupService();
        using var singleCoordinator = new SettingsRuntimeCoordinator(backupDouble);
        var settingsRepo = hostProvider.GetRequiredService<ISettingsRepository>();
        for (var i = 0; i < 10; i++)
            _ = new SettingsManager(settingsRepo, backupService: backupDouble, runtimeCoordinator: singleCoordinator);

        Assert.Equal(1, backupDouble.SubscriberCount);
        backupDouble.TriggerRestore();
        Assert.Equal(1, singleCoordinator.CurrentRestoreGeneration);

        // 6. WPF Dispatcher marshalling: background-thread SettingsChanged notification executes on the WPF STA Dispatcher thread.
        WpfTestResources.RunOnAppSta(() =>
        {
            var uiThreadId = Environment.CurrentManagedThreadId;
            var observedThreadId = -1;
            var invoked = new ManualResetEventSlim(false);

            Action<AppSettings> handler = _ =>
            {
                observedThreadId = Environment.CurrentManagedThreadId;
                invoked.Set();
            };

            hostCoordinator.SettingsChanged += handler;
            try
            {
                var bgTask = Task.Run(() =>
                {
                    Assert.NotEqual(uiThreadId, Environment.CurrentManagedThreadId);
                    hostCoordinator.PublishSettingsChanged(hostSettings.GetSettings());
                });

                // Pump WPF dispatcher frames while the background thread marshals SettingsChanged onto the STA UI thread.
                var deadline = DateTime.UtcNow.AddSeconds(5);
                while (!bgTask.IsCompleted && DateTime.UtcNow < deadline)
                {
                    var frame = new System.Windows.Threading.DispatcherFrame();
                    System.Windows.Threading.Dispatcher.CurrentDispatcher.BeginInvoke(
                        System.Windows.Threading.DispatcherPriority.Background,
                        new Action(() => frame.Continue = false));
                    System.Windows.Threading.Dispatcher.PushFrame(frame);
                }

                bgTask.GetAwaiter().GetResult();
                Assert.True(invoked.IsSet);
                Assert.Equal(uiThreadId, observedThreadId);
            }
            finally
            {
                hostCoordinator.SettingsChanged -= handler;
            }
        });
    }

    [Fact]
    public async Task SessionIssuanceAuthorization_ClosesCommitToRevocationWindow_HandlesAmbientRollback_AndAvoidsDeadlocks()
    {
        var dir = CreateSubDir("l2bf-window-and-ambient");
        using var context = new SqliteDataContext(dir);
        context.InitializeSchema();
        var uow = new SqliteUnitOfWork(context);
        var userRepo = new SqliteUserRepository(context);
        var hasher = new Pbkdf2PasswordHasher();

        var innerTracker = new SecurityRevisionTracker();
        var blockingSink = new BlockingRevocationSink(innerTracker);
        var auth = new AuthManager(userRepo, hasher, dir, unitOfWork: uow, revocationSink: blockingSink);

        var owner = auth.RegisterInitialAdministrator("owner", "Propietario", "OwnerPass1!");
        var empDeact = auth.CreateUser("empDeact", "Empleado Deact", "EmpPass1!", UserRole.Seller);
        var empReset = auth.CreateUser("empReset", "Empleado Reset", "EmpPass2!", UserRole.Seller);
        var empValid = auth.CreateUser("empValid", "Empleado Valid", "EmpPass3!", UserRole.Seller);

        // 1 & 3. Valid authentication followed by committed deactivation BEFORE revocation sink executes (tracker still holds R1).
        var deactAuth = auth.AuthenticateCredentials("empDeact", "EmpPass1!");
        blockingSink.ArmPauseBeforeNotify();
        var deactTask = Task.Run(() => auth.SetActive(empDeact.Id, false));
        Assert.True(blockingSink.WaitUntilPausedBeforeNotify(TimeSpan.FromSeconds(5)));

        // At this deterministic point: SQLite committed IsActive=0, yet innerTracker still has old SecurityRevision R1.
        Assert.Equal(deactAuth.SecurityRevision, innerTracker.GetUserSecurityRevision(empDeact.UserGuid));
        var deactIssued = false;
        var deactEx = Assert.Throws<InvalidOperationException>(() =>
            auth.AuthorizeSessionIssuance(deactAuth, _ => deactIssued = true));
        Assert.False(deactIssued);
        Assert.Contains("desactivada", deactEx.Message, StringComparison.OrdinalIgnoreCase);

        blockingSink.ReleaseNotify();
        await deactTask.WaitAsync(TimeSpan.FromSeconds(5));

        // 2 & 3. Valid authentication followed by committed password reset BEFORE revocation sink executes (tracker still holds R1).
        var resetAuth = auth.AuthenticateCredentials("empReset", "EmpPass2!");
        blockingSink.ArmPauseBeforeNotify();
        var resetTask = Task.Run(() => auth.ResetPassword(empReset.Id, "NuevaEmpPass2!"));
        Assert.True(blockingSink.WaitUntilPausedBeforeNotify(TimeSpan.FromSeconds(5)));

        Assert.Equal(resetAuth.SecurityRevision, innerTracker.GetUserSecurityRevision(empReset.UserGuid));
        var resetIssued = false;
        var resetEx = Assert.Throws<InvalidOperationException>(() =>
            auth.AuthorizeSessionIssuance(resetAuth, _ => resetIssued = true));
        Assert.False(resetIssued);
        Assert.Contains("credenciales", resetEx.Message, StringComparison.OrdinalIgnoreCase);

        blockingSink.ReleaseNotify();
        await resetTask.WaitAsync(TimeSpan.FromSeconds(5));

        // 4. Revocation sink throwing after committed deactivation/password reset still prevents stale credentials from issuing a session.
        var empSinkFail = auth.CreateUser("empSinkFail", "Empleado SinkFail", "SinkPass1!", UserRole.Seller);
        var throwingAuth = new AuthManager(userRepo, hasher, dir, unitOfWork: uow, revocationSink: new ThrowingRevocationSink());
        throwingAuth.Login("owner", "OwnerPass1!");
        var staleBeforeSinkFail = throwingAuth.AuthenticateCredentials("empSinkFail", "SinkPass1!");
        throwingAuth.SetActive(empSinkFail.Id, false); // Commits despite sink exception.
        Assert.Throws<InvalidOperationException>(() => throwingAuth.AuthorizeSessionIssuance(staleBeforeSinkFail));

        // 5. Outer ambient transaction rollback MUST NOT fire revocation notification and MUST leave user active.
        var ambientTracker = new SecurityRevisionTracker();
        var ambientNotifications = 0;
        ambientTracker.SetHandlers(_ => Interlocked.Increment(ref ambientNotifications));
        var ambientAuth = new AuthManager(userRepo, hasher, dir, unitOfWork: uow, revocationSink: ambientTracker);
        ambientAuth.Login("owner", "OwnerPass1!");

        var validAuthBeforeAmbient = ambientAuth.AuthenticateCredentials("empValid", "EmpPass3!");
        Assert.Throws<InvalidOperationException>(() => uow.ExecuteInTransaction(() =>
        {
            ambientAuth.SetActive(empValid.Id, false);
            throw new InvalidOperationException("Rollback exterior simulado.");
        }));
        Assert.Equal(0, ambientNotifications);
        Assert.True(userRepo.GetById(empValid.Id)!.IsActive);

        // 6. Valid authentication without concurrent security changes authorizes cleanly.
        var validCommitted = false;
        var authorizedUser = ambientAuth.AuthorizeSessionIssuance(validAuthBeforeAmbient, _ => validCommitted = true);
        Assert.True(validCommitted);
        Assert.Equal(empValid.UserGuid, authorizedUser.UserGuid);

        // 7. Local owner session remained preserved throughout all operations.
        Assert.Equal(owner.UserGuid, auth.CurrentUser!.UserGuid);

        // 8. Concurrent AuthorizeSessionIssuance vs SetActive/ResetPassword completes with zero deadlocks (strict lock order).
        var empStress = auth.CreateUser("empStress", "Empleado Stress", "StressPass1!", UserRole.Seller);
        using var startBarrier = new Barrier(2);
        var tIssuance = Task.Run(() =>
        {
            startBarrier.SignalAndWait(TimeSpan.FromSeconds(5));
            for (var i = 0; i < 10; i++)
            {
                try
                {
                    var creds = auth.AuthenticateCredentials("empStress", "StressPass1!");
                    auth.AuthorizeSessionIssuance(creds, _ => { });
                }
                catch (InvalidOperationException)
                {
                    // Expected once deactivated concurrently.
                }
            }
        });
        var tSecurity = Task.Run(() =>
        {
            startBarrier.SignalAndWait(TimeSpan.FromSeconds(5));
            for (var i = 0; i < 5; i++)
            {
                auth.SetActive(empStress.Id, false);
                auth.SetActive(empStress.Id, true);
            }
        });

        await Task.WhenAll(tIssuance, tSecurity).WaitAsync(TimeSpan.FromSeconds(15));
    }

    private static ServiceProvider BuildHostProvider(string dataDirectory)
    {
        var services = new ServiceCollection();
        services.AddTiendaBodegasServices(dataDirectory);
        services.AddOfflineTestExchangeRates();
        return services.BuildServiceProvider();
    }

    private string CreateSubDir(string name)
    {
        var path = Path.Combine(_tempRoot, name);
        Directory.CreateDirectory(path);
        return path;
    }

    private sealed class SynchronizedPasswordHasher(IPasswordHasher inner) : IPasswordHasher
    {
        private string? _targetHash;
        private ManualResetEventSlim? _entered;
        private ManualResetEventSlim? _release;

        public void ArmPauseForTargetHash(string targetHash)
        {
            _targetHash = targetHash;
            _entered = new ManualResetEventSlim(false);
            _release = new ManualResetEventSlim(false);
        }

        public bool WaitUntilVerifyEntered(TimeSpan timeout) =>
            _entered != null && _entered.Wait(timeout);

        public void ReleaseVerify() => _release?.Set();

        public string Hash(string password) => inner.Hash(password);

        public bool Verify(string password, string storedHash)
        {
            var result = inner.Verify(password, storedHash);
            if (_targetHash != null && string.Equals(storedHash, _targetHash, StringComparison.Ordinal))
            {
                _targetHash = null;
                _entered?.Set();
                _release?.Wait(TimeSpan.FromSeconds(10));
            }

            return result;
        }
    }

    private sealed class FailingUpdateUserRepository(IUserRepository inner) : IUserRepository
    {
        public IEnumerable<User> GetAll() => inner.GetAll();
        public User? GetById(int id) => inner.GetById(id);
        public User? GetByUsername(string username) => inner.GetByUsername(username);
        public User? GetByGuid(Guid userGuid) => inner.GetByGuid(userGuid);
        public void Add(User user) => inner.Add(user);
        public void Update(User user) => throw new IOException("Fallo simulado al actualizar usuario.");
    }

    private sealed class BlockingRevocationSink(SecurityRevisionTracker inner) : ISessionRevocationSink
    {
        private ManualResetEventSlim? _entered;
        private ManualResetEventSlim? _release;

        public void ArmPauseBeforeNotify()
        {
            _entered = new ManualResetEventSlim(false);
            _release = new ManualResetEventSlim(false);
        }

        public bool WaitUntilPausedBeforeNotify(TimeSpan timeout) =>
            _entered != null && _entered.Wait(timeout);

        public void ReleaseNotify() => _release?.Set();

        public long GetUserSecurityRevision(Guid userGuid) => inner.GetUserSecurityRevision(userGuid);

        public void NotifyUserSecurityChanged(SessionRevocationNotification notification)
        {
            var entered = Interlocked.Exchange(ref _entered, null);
            var release = _release;
            if (entered != null && release != null)
            {
                entered.Set();
                release.Wait(TimeSpan.FromSeconds(10));
                _release = null;
            }

            inner.NotifyUserSecurityChanged(notification);
        }

        public void NotifySessionInvalidated(string? sessionId, Guid userGuid, SessionRevocationReason reason) =>
            inner.NotifySessionInvalidated(sessionId, userGuid, reason);

        public void NotifyAllSessionsRevoked(SessionRevocationReason reason) =>
            inner.NotifyAllSessionsRevoked(reason);
    }

    private sealed class ThrowingRevocationSink : ISessionRevocationSink
    {
        public long GetUserSecurityRevision(Guid userGuid) => 0;
        public void NotifyUserSecurityChanged(SessionRevocationNotification notification) =>
            throw new InvalidOperationException("Fallo simulado del sink de revocación.");
        public void NotifySessionInvalidated(string? sessionId, Guid userGuid, SessionRevocationReason reason) =>
            throw new InvalidOperationException("Fallo simulado del sink de revocación.");
        public void NotifyAllSessionsRevoked(SessionRevocationReason reason) =>
            throw new InvalidOperationException("Fallo simulado del sink de revocación.");
    }

    private sealed class TriggerableBackupService : IDatabaseBackupService
    {
        private event Action? _restored;

        public int SubscriberCount => _restored?.GetInvocationList().Length ?? 0;
        public string ActiveDataDirectory => string.Empty;
        public string ActiveDatabasePath => string.Empty;

        public event Action? DatabaseRestored
        {
            add => _restored += value;
            remove => _restored -= value;
        }

        public void TriggerRestore() => _restored?.Invoke();
        public void CreateBackup(string destinationFilePath) { }
        public void RestoreBackup(string backupFilePath) => _restored?.Invoke();
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            if (Directory.Exists(_tempRoot))
                Directory.Delete(_tempRoot, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
