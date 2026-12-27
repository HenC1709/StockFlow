using System.Globalization;
using System.IO;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using TiendaBodegas.Application.DTOs;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Application.Services;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Enums;
using TiendaBodegas.Domain.Exceptions;
using TiendaBodegas.Domain.Interfaces;
using TiendaBodegas.Infrastructure.Persistence.Sqlite;
using TiendaBodegas.UI;
using TiendaBodegas.UI.Services;
using TiendaBodegas.UI.ViewModels;
using TiendaBodegas.UI.Views;
using Xunit;

namespace TiendaBodegas.Tests;

/// <summary>
/// Real-SQLite and WPF STA verification suite for E8.4 Batch 1:
/// SQLite v30 migration (DEC-04), transversal idempotency (LAN-004),
/// selective optimistic concurrency, and stale commercial data guards (LAN-005).
/// </summary>
[Collection(WpfStaticStateCollection.Name)]
public sealed class LanIdempotencyAndConcurrencyTests : IDisposable
{
    private readonly string _tempRoot;

    public LanIdempotencyAndConcurrencyTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "StockFlowLanLote1_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public void Migration_V29ToV30_PreservesHistoricalData_SetsInitialVersions_AndRemainsIdempotent()
    {
        var dbDir = Path.Combine(_tempRoot, "mig-v29-v30");
        Directory.CreateDirectory(dbDir);

        using var context = new SqliteDataContext(dbDir);
        PrepareDatabaseAtVersion29(context);

        using (var conn = context.CreateRawOpenConnection())
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                INSERT INTO Settings (Id, BusinessName, CurrencyCode, DefaultLowStockThreshold, ThemeMode)
                VALUES (1, 'Bodega Historica', 'COP', 5, 'Dark');

                INSERT INTO Products (Name, SKU, Category, SupplierId, PurchasePrice, SalePrice, MinStock)
                VALUES ('Arroz 1kg', 'SKU-H-1', 'Alimentos', NULL, '3000', '4500', 2);

                INSERT INTO StockMovements (Date, ProductId, Quantity, MovementType, Notes, UnitPrice, CurrencyCode, ProductSku, OriginType)
                VALUES ('2026-06-01T10:00:00', 1, 10, 0, 'Stock inicial', '3000', 'COP', 'SKU-H-1', 4);

                INSERT INTO StockMovements (Date, ProductId, Quantity, MovementType, Notes, UnitPrice, CurrencyCode, ProductSku, OriginType)
                VALUES ('2026-06-02T10:00:00', 1, 1, 1, 'Reserva envio legacy', '4500', 'COP', 'SKU-H-1', 1);

                INSERT INTO Dispatches (
                    CreatedAt, UpdatedAt, MovementId, ProductId, ProductSku, ProductName, Quantity,
                    UnitPrice, SubtotalAmount, TotalAmount, PaymentMethod, Status, RecipientName, DestinationAddress,
                    SalePaymentMethod, IsLegacyPreV29
                )
                VALUES (
                    '2026-06-02T10:00:00', '2026-06-02T10:00:00', 2, 1, 'SKU-H-1', 'Arroz 1kg', 1,
                    '4500', '4500', '4500', 0, 1, 'Cliente Legacy', 'Calle 10', 0, 1
                );

                INSERT INTO CashClosures (
                    EmployeeGuid, EmployeeName, PeriodStart, PeriodEnd, ClosedAt, CurrencyCode,
                    OpeningFloat, CashSalesAmount, ExpectedCash, CountedCash, CashDifference
                )
                VALUES (
                    '11111111-1111-1111-1111-111111111111', 'Ana', '2026-06-01T08:00:00', '2026-06-01T18:00:00',
                    '2026-06-01T18:05:00', 'COP', '50000', '90000', '140000', '140000', '0'
                );

                INSERT INTO StoreCreditAccounts (
                    CustomerName, CustomerDocument, ProductSummary, OriginalAmount, PaidAmount, Status,
                    CreatedAt, UpdatedAt, CurrencyCode, OperationId
                )
                VALUES (
                    'Pedro Historico', 'CC 1020304050', '1 x Arroz 1kg', '4500', '0', 0,
                    '2026-06-02T11:00:00', '2026-06-02T11:00:00', 'COP', 'OP-LEGACY-ACC-1'
                );
                """;
            cmd.ExecuteNonQuery();
        }

        SqliteSchemaMigrator.Migrate(context);
        Assert.Equal(Enumerable.Range(1, 30).ToArray(), SqliteSchemaMigrator.GetAppliedVersions(context).ToArray());

        // Second migration pass must be a safe no-op.
        SqliteSchemaMigrator.Migrate(context);
        Assert.Equal(Enumerable.Range(1, 30).ToArray(), SqliteSchemaMigrator.GetAppliedVersions(context).ToArray());

        using (var conn = context.CreateRawOpenConnection())
        {
            AssertIntegrityAndForeignKeys(conn);

            Assert.Equal(1L, ReadScalarLong(conn, "SELECT Version FROM Products WHERE Id = 1;"));
            Assert.Equal(1L, ReadScalarLong(conn, "SELECT Version FROM Settings WHERE Id = 1;"));
            Assert.Equal("Dark", ReadScalarString(conn, "SELECT ThemeMode FROM Settings WHERE Id = 1;"));
            Assert.Equal(1L, ReadScalarLong(conn, "SELECT IsLegacyPreV29 FROM Dispatches WHERE Id = 1;"));
            Assert.Equal("140000", ReadScalarString(conn, "SELECT CountedCash FROM CashClosures WHERE Id = 1;"));
            Assert.Equal("OP-LEGACY-ACC-1", ReadScalarString(conn, "SELECT OperationId FROM StoreCreditAccounts WHERE Id = 1;"));
            Assert.Equal(0L, ReadScalarLong(conn, "SELECT COUNT(*) FROM IdempotencyRecords;"));
        }
    }

    [Fact]
    public void Migration_V30_RollsBackAtomicallyOnIntermediateFailure_WithoutPartialSchema()
    {
        var dbDir = Path.Combine(_tempRoot, "mig-v30-rollback");
        Directory.CreateDirectory(dbDir);

        using var context = new SqliteDataContext(dbDir);
        PrepareDatabaseAtVersion29(context);

        // Pre-add Products.Version so v30 fails mid-script after CREATE TABLE IdempotencyRecords.
        using (var conn = context.CreateRawOpenConnection())
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "ALTER TABLE Products ADD COLUMN Version INTEGER NOT NULL DEFAULT 1;";
            cmd.ExecuteNonQuery();
        }

        Assert.Throws<SqliteException>(() => SqliteSchemaMigrator.Migrate(context));

        // Both IdempotencyRecords and SchemaVersions=30 must have rolled back completely.
        Assert.Equal(Enumerable.Range(1, 29).ToArray(), SqliteSchemaMigrator.GetAppliedVersions(context).ToArray());
        using (var conn = context.CreateRawOpenConnection())
        {
            Assert.Equal(0L, ReadScalarLong(conn, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='IdempotencyRecords';"));
        }
    }

    [Fact]
    public async Task Idempotency_CoreCommercialMutations_RecoverConfirmedResultWithoutRepeatingSideEffects()
    {
        var dbDir = Path.Combine(_tempRoot, "idemp-core");
        Directory.CreateDirectory(dbDir);

        using var sp = BuildProvider(dbDir);
        var auth = sp.GetRequiredService<IAuthService>();
        var catalog = sp.GetRequiredService<ICatalogService>();
        var inventory = sp.GetRequiredService<IInventoryService>();
        var dispatches = sp.GetRequiredService<IDispatchService>();
        var credits = sp.GetRequiredService<IStoreCreditService>();
        var customerCredit = sp.GetRequiredService<ICustomerCreditService>();
        var closures = sp.GetRequiredService<ICashClosureService>();
        var settings = sp.GetRequiredService<ISettingsService>();

        var owner = auth.RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        await settings.UpdateSettingsAsync("Bodega Lote 1", "COP", 5);

        // 1. Supplier without explicit code (prevents duplicate PRV-XX).
        var sup1 = catalog.CreateSupplier("Distribuidora Alfa", "3001112233", "Alimentos", SupplierStatus.Active, "", "OP-SUP-1");
        var sup2 = catalog.CreateSupplier("Distribuidora Alfa", "3001112233", "Alimentos", SupplierStatus.Active, "", "OP-SUP-1");
        Assert.Equal(sup1.Id, sup2.Id);
        Assert.Equal(sup1.Code, sup2.Code);
        Assert.Single(catalog.GetAllSuppliers());

        // 2. Product creation + initial stock.
        var prod1 = catalog.CreateProduct("Cafe 500g", "SKU-ID-1", "Alimentos", sup1.Id, 10_000m, 18_000m, 2, "OP-PROD-1");
        var prod2 = catalog.CreateProduct("Cafe 500g", "SKU-ID-1", "Alimentos", sup1.Id, 10_000m, 18_000m, 2, "OP-PROD-1");
        Assert.Equal(prod1.Id, prod2.Id);
        var init1 = inventory.RegisterInitialStockWithResult(prod1.Id, 30, "Stock inicial", "OP-INIT-1");
        var init2 = inventory.RegisterInitialStockWithResult(prod1.Id, 30, "Stock inicial", "OP-INIT-1");
        Assert.Equal(init1.MovementId, init2.MovementId);
        Assert.Equal(30, inventory.GetTotalStockByProduct(prod1.Id));

        // 3. Cash sale via RegisterMovementWithResult.
        var saleReq = new StockMovementRequest(
            prod1.Id, MovementType.Exit, 2, "Venta mostrador", PaymentMethodType.Cash,
            ExpectedUnitPrice: 18_000m, ExpectedProductVersion: prod1.Version, ExpectedCurrencyCode: "COP", OperationId: "OP-SALE-1");
        var sale1 = inventory.RegisterMovementWithResult(saleReq);
        var sale2 = inventory.RegisterMovementWithResult(saleReq);
        Assert.Equal(sale1.MovementId, sale2.MovementId);
        Assert.Equal(28, inventory.GetTotalStockByProduct(prod1.Id));

        // 4. Quick stock adjustment.
        var adj1 = inventory.AdjustStockQuick(prod1.Id, -1, "Merma", "OP-ADJ-1");
        var adj2 = inventory.AdjustStockQuick(prod1.Id, -1, "Merma", "OP-ADJ-1");
        Assert.Equal(adj1.Id, adj2.Id);
        Assert.Equal(27, inventory.GetTotalStockByProduct(prod1.Id));

        // 5. Market combo without explicit SKU (prevents duplicate CMB-XXXX-2).
        var comboReq = new AssembleMarketComboRequest(
            "Pack Desayuno", "", "Combos", 34_000m, 2, [new MarketComboComponentRequest(prod1.Id, 2)], 1, OperationId: "OP-CMB-1");
        var cmb1 = inventory.AssembleMarketCombo(comboReq);
        var cmb2 = inventory.AssembleMarketCombo(comboReq);
        Assert.Equal(cmb1.ComboProductId, cmb2.ComboProductId);
        Assert.Equal(cmb1.ComboSku, cmb2.ComboSku);
        Assert.Equal(23, inventory.GetTotalStockByProduct(prod1.Id));
        Assert.Equal(2, inventory.GetTotalStockByProduct(cmb1.ComboProductId));

        // 6. Dispatch create, approve, collect, stop, and refund.
        var dispReq = new CreateDispatchRequest(
            prod1.Id, 1, "Maria Envio", "Calle 5", DispatchPaymentMethod.CashOnDelivery,
            ExpectedUnitPrice: 18_000m, ExpectedProductVersion: prod1.Version, ExpectedCurrencyCode: "COP", OperationId: "OP-DSP-CRT-1");
        var d1 = dispatches.CreatePendingDispatch(dispReq);
        var d2 = dispatches.CreatePendingDispatch(dispReq);
        Assert.Equal(d1.Id, d2.Id);
        Assert.Equal(22, inventory.GetTotalStockByProduct(prod1.Id));

        var app1 = dispatches.ApproveDispatch(d1.Id, "OK", "OP-DSP-APP-1");
        var app2 = dispatches.ApproveDispatch(d1.Id, "OK", "OP-DSP-APP-1");
        Assert.Equal(app1.Id, app2.Id);
        Assert.Equal(DispatchStatus.Approved, app2.Status);

        var col1 = dispatches.RegisterDispatchCollection(d1.Id, PaymentMethodType.Cash, null, "OP-DSP-COL-1");
        var col2 = dispatches.RegisterDispatchCollection(d1.Id, PaymentMethodType.Cash, null, "OP-DSP-COL-1");
        Assert.Equal(col1.CollectedAt, col2.CollectedAt);
        Assert.True(col2.IsCollected);

        var stop1 = dispatches.StopDispatch(d1.Id, "Cancelado", "OP-DSP-STOP-1");
        var stop2 = dispatches.StopDispatch(d1.Id, "Cancelado", "OP-DSP-STOP-1");
        Assert.Equal(DispatchStatus.Stopped, stop2.Status);
        Assert.Equal(23, inventory.GetTotalStockByProduct(prod1.Id));

        var ref1 = dispatches.RegisterDispatchRefund(d1.Id, PaymentMethodType.Cash, null, "OP-DSP-REF-1");
        var ref2 = dispatches.RegisterDispatchRefund(d1.Id, PaymentMethodType.Cash, null, "OP-DSP-REF-1");
        Assert.Equal(ref1.RefundedAt, ref2.RefundedAt);
        Assert.True(ref2.IsRefunded);

        // 7. Credit governance approval, authorized credit sale, payment, balance apply, refund, and reversal.
        var customer = customerCredit.RegisterOrUpdateCustomer(new RegisterCustomerRequest("Carlos Credito", CustomerDocumentType.Cc, "1020304050"));
        var authReq1 = customerCredit.SubmitAuthorizationRequest(new SubmitCreditAuthorizationRequest(customer.CustomerId, 500_000m, "Frecuente", OperationId: "OP-REQ-1"));
        var authReq2 = customerCredit.SubmitAuthorizationRequest(new SubmitCreditAuthorizationRequest(customer.CustomerId, 500_000m, "Frecuente", OperationId: "OP-REQ-1"));
        Assert.Equal(authReq1.Id, authReq2.Id);

        var approved1 = customerCredit.ApproveRequest(new ApproveCreditRequestCommand(authReq1.Id, 500_000m, "Aprobado", OperationId: "OP-REQ-APP-1"));
        var approved2 = customerCredit.ApproveRequest(new ApproveCreditRequestCommand(authReq1.Id, 500_000m, "Aprobado", OperationId: "OP-REQ-APP-1"));
        Assert.Equal(approved1.CreditLineId, approved2.CreditLineId);
        Assert.Equal(500_000m, approved2.ApprovedLimit);

        var cSaleReq = new CreateAuthorizedCreditSaleRequest(
            customer.CustomerId,
            [new CreditSaleItemRequest(prod1.Id, 2, 18_000m, prod1.Version)],
            2,
            InstallmentFrequency.Monthly,
            "Compra a cuotas",
            OperationId: "OP-CSALE-1",
            ExpectedMonthlyFinancingRatePercent: 0m,
            ExpectedCurrencyCode: "COP",
            ExpectedSettingsVersion: settings.GetSettings().Version);
        var cs1 = customerCredit.CreateAuthorizedCreditSale(cSaleReq);
        var cs2 = customerCredit.CreateAuthorizedCreditSale(cSaleReq);
        Assert.Equal(cs1.Id, cs2.Id);
        Assert.Equal(21, inventory.GetTotalStockByProduct(prod1.Id));

        // Second credit for balance application test.
        var csOther = customerCredit.CreateAuthorizedCreditSale(new CreateAuthorizedCreditSaleRequest(
            customer.CustomerId, [new CreditSaleItemRequest(prod1.Id, 1, 18_000m, prod1.Version)], 1, InstallmentFrequency.Monthly, OperationId: "OP-CSALE-2"));

        // Overpay first credit to create 14,000 COP customer credit balance.
        var payReq = new RegisterStoreCreditPaymentRequest(cs1.Id, 50_000m, PaymentMethodType.Cash, Notes: "Liquidacion", OperationId: "OP-PAY-1", OverpaymentHandling: OverpaymentHandlingMode.CreditBalance);
        var p1 = credits.RegisterPayment(payReq);
        var p2 = credits.RegisterPayment(payReq);
        Assert.Equal(p1.Id, p2.Id);

        var applyReq = new ApplyCustomerCreditBalanceRequest(cs1.Id, csOther.Id, 10_000m, "Cruce", OperationId: "OP-APPLY-1");
        var ap1 = credits.ApplyCustomerCreditBalanceToCredit(applyReq);
        var ap2 = credits.ApplyCustomerCreditBalanceToCredit(applyReq);
        Assert.Equal(ap1.Id, ap2.Id);

        var balRefReq = new RefundCustomerCreditBalanceRequest(cs1.Id, 4_000m, PaymentMethodType.Cash, Notes: "Devuelto", OperationId: "OP-BREF-1");
        var br1 = credits.RefundCustomerCreditBalance(balRefReq);
        var br2 = credits.RefundCustomerCreditBalance(balRefReq);
        Assert.Equal(br1.CustomerCreditBalance, br2.CustomerCreditBalance);
        Assert.Equal(0m, br2.CustomerCreditBalance);

        var revReq = new ReverseStoreCreditPaymentRequest(csOther.Id, ap1.Id, "Correccion", OperationId: "OP-REV-1");
        var rv1 = credits.ReversePayment(revReq);
        var rv2 = credits.ReversePayment(revReq);
        Assert.Equal(rv1.Id, rv2.Id);

        // 8. Cash closure idempotent recovery.
        var start = DateTime.Now.AddHours(-1);
        var end = DateTime.Now;
        var clsReq = new RegisterCashClosureRequest(owner.UserGuid, start, end, 20_000m, 56_000m, "Turno 1", OperationId: "OP-CLS-1");
        var cl1 = closures.RegisterClosure(clsReq);
        var cl2 = closures.RegisterClosure(clsReq);
        Assert.Equal(cl1.Id, cl2.Id);
        Assert.Equal(cl1.ExpectedCash, cl2.ExpectedCash);
        Assert.Single(closures.GetClosures());
    }

    [Fact]
    public void Idempotency_RejectsConflictingPayload_DifferentActor_DeactivatedUser_AndLostPermissions()
    {
        var dbDir = Path.Combine(_tempRoot, "idemp-security");
        Directory.CreateDirectory(dbDir);

        using var ownerSp = BuildProvider(dbDir);
        ownerSp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var sellerA = ownerSp.GetRequiredService<IUserService>().CreateUser("sellerA", "Vendedor A", "ClaveSegura1!");
        ownerSp.GetRequiredService<IUserService>().CreateUser("sellerB", "Vendedor B", "ClaveSegura1!");
        var product = ownerSp.GetRequiredService<ICatalogService>().CreateProduct("Jabon", "SKU-SEC-1", "Limpieza", null, 2m, 5m, 1);
        ownerSp.GetRequiredService<IInventoryService>().RegisterInitialStock(product.Id, 20);

        using var spA = BuildProvider(dbDir);
        spA.GetRequiredService<IAuthService>().Login("sellerA", "ClaveSegura1!");
        using var spB = BuildProvider(dbDir);
        spB.GetRequiredService<IAuthService>().Login("sellerB", "ClaveSegura1!");

        var reqA = new StockMovementRequest(product.Id, MovementType.Exit, 1, "Venta A", PaymentMethodType.Cash, OperationId: "OP-SEC-SALE-1");
        var confirmed = spA.GetRequiredService<IInventoryService>().RegisterMovementWithResult(reqA);

        // 1. Same key with different payload -> PayloadMismatch.
        var payloadEx = Assert.Throws<IdempotencyConflictException>(() =>
            spA.GetRequiredService<IInventoryService>().RegisterMovementWithResult(reqA with { Quantity = 2 }));
        Assert.Equal(IdempotencyConflictReason.PayloadMismatch, payloadEx.Reason);

        // 2. Same key used by another authenticated actor -> ActorMismatch (never leaks sellerA's result).
        var actorEx = Assert.Throws<IdempotencyConflictException>(() =>
            spB.GetRequiredService<IInventoryService>().RegisterMovementWithResult(reqA));
        Assert.Equal(IdempotencyConflictReason.ActorMismatch, actorEx.Reason);

        // 3. Deactivated user cannot recover previously confirmed operation.
        ownerSp.GetRequiredService<IUserService>().SetActive(sellerA.Id, false);
        Assert.Throws<InvalidOperationException>(() =>
            spA.GetRequiredService<IInventoryService>().RegisterMovementWithResult(reqA));

        // 4. Seller without owner/admin permission cannot recover an owner-only confirmed operation.
        var ownerSup = ownerSp.GetRequiredService<ICatalogService>().CreateSupplier("Prov Owner", "300", "General", SupplierStatus.Active, "", "OP-OWNER-SUP");
        Assert.True(ownerSup.Id > 0);
        Assert.Throws<InvalidOperationException>(() =>
            spB.GetRequiredService<ICatalogService>().CreateSupplier("Prov Owner", "300", "General", SupplierStatus.Active, "", "OP-OWNER-SUP"));

        Assert.Equal(19, ownerSp.GetRequiredService<IInventoryService>().GetTotalStockByProduct(product.Id));
        Assert.Equal(confirmed.MovementId, confirmed.MovementId);
    }

    [Fact]
    public void Idempotency_LegacyPreV30OperationIdWithoutSnapshot_RaisesExplicitLegacyConflictWithoutReexecuting()
    {
        var dbDir = Path.Combine(_tempRoot, "idemp-legacy-v29");
        Directory.CreateDirectory(dbDir);

        using (var context = new SqliteDataContext(dbDir))
        {
            PrepareDatabaseAtVersion29(context);
            using var conn = context.CreateRawOpenConnection();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO Settings (Id, BusinessName, CurrencyCode, DefaultLowStockThreshold, ThemeMode)
                VALUES (1, 'Bodega Legacy', 'COP', 5, 'Light');

                INSERT INTO Products (Name, SKU, Category, SupplierId, PurchasePrice, SalePrice, MinStock)
                VALUES ('Leche 1L', 'SKU-LEG-L1', 'Alimentos', NULL, '2000', '4000', 1);

                INSERT INTO StockMovements (Date, ProductId, Quantity, MovementType, Notes, UnitPrice, CurrencyCode, ProductSku, OriginType)
                VALUES ('2026-06-01T10:00:00', 1, 10, 0, 'Inicial', '2000', 'COP', 'SKU-LEG-L1', 4);

                INSERT INTO Customers (CustomerGuid, DocumentType, DocumentNumber, CanonicalDocument, FullName, CreatedAtUtc, UpdatedAtUtc)
                VALUES ('22222222-2222-2222-2222-222222222222', 0, '1050607080', 'CC 1050607080', 'Lucia Legacy', '2026-06-01T10:00:00Z', '2026-06-01T10:00:00Z');

                INSERT INTO CustomerCreditLines (CustomerId, Status, ApprovedLimit, CurrencyCode, UpdatedAtUtc)
                VALUES (1, 1, '200000', 'COP', '2026-06-01T10:00:00Z');

                INSERT INTO StoreCreditAccounts (
                    CustomerName, CustomerDocument, ProductSummary, OriginalAmount, PaidAmount, Status,
                    CreatedAt, UpdatedAt, CurrencyCode, CustomerCreditBalance, CustomerId, OperationId
                )
                VALUES (
                    'Lucia Legacy', 'CC 1050607080', '1 x Leche 1L', '40000', '10000', 0,
                    '2026-06-02T10:00:00', '2026-06-02T10:00:00', 'COP', '5000', 1, 'OP-PRE-V30-SALE'
                );

                INSERT INTO StoreCreditPayments (
                    StoreCreditAccountId, Date, Amount, PaymentMethod, CurrencyCode, EntryKind, OperationId, TenderedAmount
                )
                VALUES (
                    1, '2026-06-03T10:00:00', '10000', 0, 'COP', 0, 'OP-PRE-V30-PAY', '10000'
                );

                INSERT INTO StoreCreditAuditLogs (
                    TransactionId, StoreCreditAccountId, PaymentId, EventType, OccurredAt,
                    PreviousBalance, NewBalance, Amount, PaymentMethod, PreviousStatus, NewStatus, CurrencyCode
                )
                VALUES (
                    'OP-PRE-V30-BREF', 1, NULL, 'CreditBalanceRefund', '2026-06-04T10:00:00',
                    '5000', '0', '-5000', 0, 0, 0, 'COP'
                );
                """;
            cmd.ExecuteNonQuery();
        }

        // Opening via DI runs migration v30 cleanly without inventing snapshots for legacy OperationIds.
        using var sp = BuildProvider(dbDir);
        sp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var customerCredit = sp.GetRequiredService<ICustomerCreditService>();
        var credits = sp.GetRequiredService<IStoreCreditService>();

        var saleEx = Assert.Throws<IdempotencyConflictException>(() =>
            customerCredit.CreateAuthorizedCreditSale(new CreateAuthorizedCreditSaleRequest(
                1, [new CreditSaleItemRequest(1, 1)], 1, InstallmentFrequency.Monthly, OperationId: "OP-PRE-V30-SALE")));
        Assert.Equal(IdempotencyConflictReason.LegacyDuplicateWithoutSnapshot, saleEx.Reason);

        var payEx = Assert.Throws<IdempotencyConflictException>(() =>
            credits.RegisterPayment(new RegisterStoreCreditPaymentRequest(1, 10_000m, PaymentMethodType.Cash, OperationId: "OP-PRE-V30-PAY")));
        Assert.Equal(IdempotencyConflictReason.LegacyDuplicateWithoutSnapshot, payEx.Reason);

        var brefEx = Assert.Throws<IdempotencyConflictException>(() =>
            credits.RefundCustomerCreditBalance(new RefundCustomerCreditBalanceRequest(1, 5_000m, PaymentMethodType.Cash, OperationId: "OP-PRE-V30-BREF")));
        Assert.Equal(IdempotencyConflictReason.LegacyDuplicateWithoutSnapshot, brefEx.Reason);

        // Verify zero duplicate movements or payments were created.
        Assert.Equal(10, sp.GetRequiredService<IInventoryService>().GetTotalStockByProduct(1));
        Assert.Single(credits.GetPayments(1));
    }

    [Fact]
    public async Task Idempotency_RollbackOnPersistenceFailure_AndRecoveryAcrossRestartReversalAndCommercialChanges()
    {
        var dbDir = Path.Combine(_tempRoot, "idemp-recovery-edge");
        Directory.CreateDirectory(dbDir);

        int productId;
        int creditId;
        StoreCreditPaymentDto originalPayment;
        StockMovementRegistrationResultDto originalSale;

        using (var sp1 = BuildProvider(dbDir))
        {
            sp1.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
            sp1.GetRequiredService<ISettingsService>().UpdateSettings("Bodega Recovery", "USD", 5);
            var product = sp1.GetRequiredService<ICatalogService>().CreateProduct("Aceite", "SKU-REC-1", "Alimentos", null, 5m, 10m, 1);
            productId = product.Id;
            sp1.GetRequiredService<IInventoryService>().RegisterInitialStock(productId, 10);

            // 1. Simulated failure when persisting idempotency snapshot must roll back the business mutation completely.
            var faultyInventory = new InventoryManager(
                sp1.GetRequiredService<IStockMovementRepository>(),
                sp1.GetRequiredService<IProductRepository>(),
                sp1.GetRequiredService<ISupplierRepository>(),
                sp1.GetRequiredService<IProductModificationRepository>(),
                sp1.GetRequiredService<IAuthService>(),
                sp1.GetRequiredService<ISettingsService>(),
                sp1.GetRequiredService<IStoreCreditRepository>(),
                sp1.GetRequiredService<IUnitOfWork>(),
                sp1.GetRequiredService<IMarketComboRepository>(),
                sp1.GetRequiredService<IDispatchRepository>(),
                sp1.GetRequiredService<ICustomerCreditService>(),
                new ThrowingIdempotencyRepository());

            Assert.Throws<IOException>(() => faultyInventory.RegisterMovementWithResult(new StockMovementRequest(
                productId, MovementType.Exit, 2, "Debe revertirse", PaymentMethodType.Cash, OperationId: "OP-FAIL-PERSIST")));
            Assert.Equal(10, sp1.GetRequiredService<IInventoryService>().GetTotalStockByProduct(productId));

            // 2. Confirm a real sale and a credit payment before restart/reversals/currency changes.
            originalSale = sp1.GetRequiredService<IInventoryService>().RegisterMovementWithResult(new StockMovementRequest(
                productId, MovementType.Exit, 1, "Venta previa", PaymentMethodType.Cash,
                ExpectedUnitPrice: 10m, ExpectedProductVersion: 1, ExpectedCurrencyCode: "USD", OperationId: "OP-SURVIVE-SALE"));

            var credit = sp1.GetRequiredService<IStoreCreditService>().CreateManualCredit(new CreateStoreCreditRequest(
                "Cliente Recovery", 100m, "Saldo", CustomerDocument: "CC 1099001122"));
            creditId = credit.Id;
            originalPayment = sp1.GetRequiredService<IStoreCreditService>().RegisterPayment(new RegisterStoreCreditPaymentRequest(
                creditId, 40m, PaymentMethodType.Cash, Notes: "Abono 1", OperationId: "OP-SURVIVE-PAY"));

            // Reverse the payment as a separate new operation, then change price, rate, and currency (USD -> COP).
            sp1.GetRequiredService<IStoreCreditService>().ReversePayment(new ReverseStoreCreditPaymentRequest(
                creditId, originalPayment.Id, "Reversion posterior", OperationId: "OP-SURVIVE-REV"));
            sp1.GetRequiredService<ICatalogService>().UpdateProduct(productId, "Aceite", "SKU-REC-1", "Alimentos", null, 5m, 15m, 1, expectedVersion: 1);
            sp1.GetRequiredService<ICustomerCreditService>().UpdateCreditFinancingSettings(new UpdateCreditFinancingSettingsCommand(2m, 29.27m, 5, "America/Bogota"));
            await sp1.GetRequiredService<ISettingsService>().UpdateSettingsAsync("Bodega Recovery", "COP", 5);
        }

        // 3. Simulate full application restart with a fresh ServiceProvider on the same SQLite database.
        using (var sp2 = BuildProvider(dbDir))
        {
            sp2.GetRequiredService<IAuthService>().Login("owner", "AdminSegura1!");

            // Recover sale after restart + price change + currency conversion without reinterpreting its USD snapshot.
            var recoveredSale = sp2.GetRequiredService<IInventoryService>().RegisterMovementWithResult(new StockMovementRequest(
                productId, MovementType.Exit, 1, "Venta previa", PaymentMethodType.Cash,
                ExpectedUnitPrice: 10m, ExpectedProductVersion: 1, ExpectedCurrencyCode: "USD", OperationId: "OP-SURVIVE-SALE"));
            Assert.Equal(originalSale.MovementId, recoveredSale.MovementId);
            Assert.Equal("USD", recoveredSale.CurrencyCode);
            Assert.Equal(10m, recoveredSale.UnitPrice);
            Assert.Equal(9, sp2.GetRequiredService<IInventoryService>().GetTotalStockByProduct(productId));

            // Recover payment even after it was reversed by a subsequent operation.
            var recoveredPayment = sp2.GetRequiredService<IStoreCreditService>().RegisterPayment(new RegisterStoreCreditPaymentRequest(
                creditId, 40m, PaymentMethodType.Cash, Notes: "Abono 1", OperationId: "OP-SURVIVE-PAY"));
            Assert.Equal(originalPayment.Id, recoveredPayment.Id);
            Assert.Equal(40m, recoveredPayment.Amount);
            Assert.Equal(2, sp2.GetRequiredService<IStoreCreditService>().GetPayments(creditId).Count);
        }
    }

    [Fact]
    public async Task Idempotency_ConcurrentIdenticalRequestsAcrossIndependentConnections_ExecuteOnceAndRecoverDeterministically()
    {
        var dbDir = Path.Combine(_tempRoot, "idemp-concurrent");
        Directory.CreateDirectory(dbDir);

        int productId;
        int creditId;
        using (var setupSp = BuildProvider(dbDir))
        {
            setupSp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
            var product = setupSp.GetRequiredService<ICatalogService>().CreateProduct("Harina", "SKU-CONC-ID", "Alimentos", null, 2m, 6m, 1);
            productId = product.Id;
            setupSp.GetRequiredService<IInventoryService>().RegisterInitialStock(productId, 10);
            creditId = setupSp.GetRequiredService<IStoreCreditService>()
                .CreateManualCredit(new CreateStoreCreditRequest("Cliente Race", 100m, "Saldo", CustomerDocument: "CC 1011121314")).Id;
        }

        using var sp1 = BuildProvider(dbDir);
        using var sp2 = BuildProvider(dbDir);
        using var sp3 = BuildProvider(dbDir);
        sp1.GetRequiredService<IAuthService>().Login("owner", "AdminSegura1!");
        sp2.GetRequiredService<IAuthService>().Login("owner", "AdminSegura1!");
        sp3.GetRequiredService<IAuthService>().Login("owner", "AdminSegura1!");

        var providers = new[] { sp1, sp2, sp3 };

        // Concurrent identical POS sale across 3 independent SQLite connections.
        using (var gate = new ManualResetEventSlim(false))
        {
            var saleTasks = providers.Select(p => Task.Run(() =>
            {
                gate.Wait();
                return p.GetRequiredService<IInventoryService>().RegisterMovementWithResult(new StockMovementRequest(
                    productId, MovementType.Exit, 2, "Venta concurrente", PaymentMethodType.Cash,
                    ExpectedUnitPrice: 6m, ExpectedProductVersion: 1, OperationId: "OP-RACE-SALE"));
            })).ToArray();

            gate.Set();
            var saleResults = await Task.WhenAll(saleTasks);
            Assert.Single(saleResults.Select(r => r.MovementId).Distinct());
        }

        // Concurrent identical payment across 3 independent SQLite connections.
        using (var gate = new ManualResetEventSlim(false))
        {
            var payTasks = providers.Select(p => Task.Run(() =>
            {
                gate.Wait();
                return p.GetRequiredService<IStoreCreditService>().RegisterPayment(new RegisterStoreCreditPaymentRequest(
                    creditId, 25m, PaymentMethodType.Cash, Notes: "Abono concurrente", OperationId: "OP-RACE-PAY"));
            })).ToArray();

            gate.Set();
            var payResults = await Task.WhenAll(payTasks);
            Assert.Single(payResults.Select(r => r.Id).Distinct());
        }

        Assert.Equal(8, sp1.GetRequiredService<IInventoryService>().GetTotalStockByProduct(productId));
        Assert.Single(sp1.GetRequiredService<IStoreCreditService>().GetPayments(creditId));
    }

    [Fact]
    public async Task OptimisticConcurrency_ProductsCombosSettingsAndThemeToggle_PreventLostUpdatesAndPreserveTheme()
    {
        var dbDir = Path.Combine(_tempRoot, "occ-catalog-settings");
        Directory.CreateDirectory(dbDir);

        using var sp = BuildProvider(dbDir);
        sp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var catalog = sp.GetRequiredService<ICatalogService>();
        var inventory = sp.GetRequiredService<IInventoryService>();
        var settingsService = sp.GetRequiredService<ISettingsService>();

        var product = catalog.CreateProduct("Pasta 500g", "SKU-OCC-1", "Alimentos", null, 3m, 7m, 2);
        inventory.RegisterInitialStock(product.Id, 20);

        // Ordinary stock movements must NOT bump commercial Product.Version.
        inventory.RegisterMovement(new StockMovementRequest(product.Id, MovementType.Exit, 2, "Venta normal", PaymentMethodType.Cash));
        inventory.RegisterEntry(product.Id, 5, "Reposicion");
        Assert.Equal(1, sp.GetRequiredService<IProductRepository>().GetById(product.Id)!.Version);

        // 1. Two editors on the same product (expectedVersion = 1): second fails with ConcurrencyConflictException.
        catalog.UpdateProduct(product.Id, "Pasta 500g", "SKU-OCC-1", "Alimentos", null, 3m, 8m, 2, expectedVersion: 1);
        Assert.Equal(2, sp.GetRequiredService<IProductRepository>().GetById(product.Id)!.Version);
        Assert.Throws<ConcurrencyConflictException>(() =>
            catalog.UpdateProduct(product.Id, "Pasta 500g Edit2", "SKU-OCC-1", "Alimentos", null, 3m, 9m, 2, expectedVersion: 1));

        // 2. Two editors on the same market combo: second fails with ConcurrencyConflictException.
        var combo = inventory.AssembleMarketCombo(new AssembleMarketComboRequest(
            "Combo Pasta", "CMB-OCC-1", "Combos", 14m, 2, [new MarketComboComponentRequest(product.Id, 2)], 1));
        var comboDetail = inventory.GetMarketComboDetails(combo.ComboProductId)!;
        Assert.Equal(1, comboDetail.ProductVersion);

        inventory.UpdateMarketCombo(new UpdateMarketComboRequest(
            combo.ComboProductId, "Combo Pasta Plus", "CMB-OCC-1", "Combos", 15m, 2,
            [new MarketComboComponentRequest(product.Id, 2)], 1, ExpectedVersion: 1));
        Assert.Equal(2, inventory.GetMarketComboDetails(combo.ComboProductId)!.ProductVersion);

        Assert.Throws<ConcurrencyConflictException>(() =>
            inventory.UpdateMarketCombo(new UpdateMarketComboRequest(
                combo.ComboProductId, "Combo Pisado", "CMB-OCC-1", "Combos", 16m, 2,
                [new MarketComboComponentRequest(product.Id, 2)], 1, ExpectedVersion: 1)));

        // 3. Settings commercial concurrency + ThemeMode independence.
        var initialSettings = settingsService.GetSettings();
        var versionBeforeTheme = initialSettings.Version;

        // Theme toggle must NOT advance commercial Version.
        var afterTheme = settingsService.UpdateThemeMode(ThemeModes.Dark);
        Assert.Equal(ThemeModes.Dark, afterTheme.ThemeMode);
        Assert.Equal(versionBeforeTheme, afterTheme.Version);

        // Commercial save with original expectedVersion and themeMode: null succeeds AND preserves Dark theme!
        var updatedCommercial = await settingsService.UpdateSettingsAsync(
            "Bodega Actualizada",
            initialSettings.CurrencyCode,
            8,
            themeMode: null,
            cancellationToken: CancellationToken.None,
            shippingBaseFee: 1000m,
            shippingRatePerKm: null,
            shippingRatePerMinute: null,
            enabledPaymentMethods: null,
            addiCommissionPercent: null,
            sistecreditoCommissionPercent: null,
            creditFeeMode: null,
            allowFallbackRate: false,
            expectedVersion: versionBeforeTheme);

        Assert.Equal(ThemeModes.Dark, updatedCommercial.Settings.ThemeMode);
        Assert.Equal(versionBeforeTheme + 1, updatedCommercial.Settings.Version);

        // Second commercial editor still holding versionBeforeTheme must get ConcurrencyConflictException.
        await Assert.ThrowsAsync<ConcurrencyConflictException>(() => settingsService.UpdateSettingsAsync(
            "Bodega Obsoleta",
            initialSettings.CurrencyCode,
            12,
            themeMode: null,
            cancellationToken: CancellationToken.None,
            shippingBaseFee: null,
            shippingRatePerKm: null,
            shippingRatePerMinute: null,
            enabledPaymentMethods: null,
            addiCommissionPercent: null,
            sistecreditoCommissionPercent: null,
            creditFeeMode: null,
            allowFallbackRate: false,
            expectedVersion: versionBeforeTheme));
    }

    [Fact]
    public async Task StaleCommercialData_RejectsStalePriceComboRecipeFinancingRateCurrencyAndArbitraryPriceInjection()
    {
        var dbDir = Path.Combine(_tempRoot, "stale-commercial");
        Directory.CreateDirectory(dbDir);

        using var sp = BuildProvider(dbDir);
        sp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var settings = sp.GetRequiredService<ISettingsService>();
        var catalog = sp.GetRequiredService<ICatalogService>();
        var inventory = sp.GetRequiredService<IInventoryService>();
        var dispatches = sp.GetRequiredService<IDispatchService>();
        var customerCredit = sp.GetRequiredService<ICustomerCreditService>();

        await settings.UpdateSettingsAsync("Bodega Precios", "COP", 5);
        var p1 = catalog.CreateProduct("Arroz 5kg", "SKU-ST-1", "Alimentos", null, 12_000m, 20_000m, 1);
        var p2 = catalog.CreateProduct("Azucar 1kg", "SKU-ST-2", "Alimentos", null, 3_000m, 5_000m, 1);
        var pTemp = catalog.CreateProduct("Producto Temporal", "SKU-ST-DEL", "Hogar", null, 1_000m, 2_000m, 0);
        inventory.RegisterInitialStock(p1.Id, 20);
        inventory.RegisterInitialStock(p2.Id, 20);

        var combo = inventory.AssembleMarketCombo(new AssembleMarketComboRequest(
            "Combo Hogar", "CMB-ST-1", "Combos", 24_000m, 3,
            [new MarketComboComponentRequest(p1.Id, 1), new MarketComboComponentRequest(p2.Id, 1)], 1));

        var customer = CreditLineTestHelper.AuthorizeCustomerCredit(sp, "CC 1070809010", "Cliente Precios", 1_000_000m);

        // 1. Arbitrary lower price injection must be rejected (preserves E8.2 catalog pricing authority).
        var injEx = Assert.Throws<StaleCommercialDataException>(() =>
            inventory.RegisterMovementWithResult(new StockMovementRequest(
                p1.Id, MovementType.Exit, 1, "Intento rebaja", PaymentMethodType.Cash,
                ExpectedUnitPrice: 1_000m, ExpectedProductVersion: p1.Version, ExpectedCurrencyCode: "COP")));
        Assert.Single(injEx.ChangedItems);
        Assert.Equal(20_000m, injEx.ChangedItems[0].CurrentUnitPrice);

        // 2. Price modified between preparation and confirmation (POS sale & dispatch).
        catalog.UpdateProduct(p1.Id, "Arroz 5kg", "SKU-ST-1", "Alimentos", null, 12_000m, 25_000m, 1, expectedVersion: 1);
        Assert.Throws<StaleCommercialDataException>(() =>
            inventory.RegisterMovementWithResult(new StockMovementRequest(
                p1.Id, MovementType.Exit, 1, "Venta precio viejo", PaymentMethodType.Cash,
                ExpectedUnitPrice: 20_000m, ExpectedProductVersion: 1, ExpectedCurrencyCode: "COP")));
        Assert.Throws<StaleCommercialDataException>(() =>
            dispatches.CreatePendingDispatch(new CreateDispatchRequest(
                p1.Id, 1, "Destinatario", "Dir 1", DispatchPaymentMethod.CashOnDelivery,
                ExpectedUnitPrice: 20_000m, ExpectedProductVersion: 1, ExpectedCurrencyCode: "COP")));

        // 3. Combo composition modified before sale -> version increments and stale sale is rejected.
        inventory.UpdateMarketCombo(new UpdateMarketComboRequest(
            combo.ComboProductId, "Combo Hogar", "CMB-ST-1", "Combos", 24_000m, 3,
            [new MarketComboComponentRequest(p1.Id, 1), new MarketComboComponentRequest(p2.Id, 2)], 1, ExpectedVersion: 1));
        Assert.Throws<StaleCommercialDataException>(() =>
            inventory.RegisterMovementWithResult(new StockMovementRequest(
                combo.ComboProductId, MovementType.Exit, 1, "Combo receta vieja", PaymentMethodType.Cash,
                ExpectedUnitPrice: 24_000m, ExpectedProductVersion: 1, ExpectedCurrencyCode: "COP")));

        // 4. Multi-item credit sale where 1 item is valid and 1 item was deleted -> full atomic rollback.
        catalog.DeleteProduct(pTemp.Id);
        var p1Latest = sp.GetRequiredService<IProductRepository>().GetById(p1.Id)!;
        var stockBeforeMulti = inventory.GetTotalStockByProduct(p1.Id);
        Assert.Throws<StaleCommercialDataException>(() =>
            customerCredit.CreateAuthorizedCreditSale(new CreateAuthorizedCreditSaleRequest(
                customer.CustomerId,
                [
                    new CreditSaleItemRequest(p1.Id, 1, p1Latest.SalePrice, p1Latest.Version),
                    new CreditSaleItemRequest(pTemp.Id, 1, 2_000m, 1)
                ],
                1,
                InstallmentFrequency.Monthly,
                ExpectedMonthlyFinancingRatePercent: 0m,
                ExpectedCurrencyCode: "COP")));
        Assert.Equal(stockBeforeMulti, inventory.GetTotalStockByProduct(p1.Id));
        Assert.Equal(0m, customerCredit.LookupCustomerByDocument(CustomerDocumentType.Cc, "1070809010")!.UsedCredit);

        // 5. Financing rate changed between preview and confirmation -> rejected cleanly.
        var preview = customerCredit.PreviewAuthorizedCreditSale(new CreditSalePreviewRequest(
            customer.CustomerId, [new CreditSaleItemRequest(p1.Id, 1)], 3, InstallmentFrequency.Monthly));
        customerCredit.UpdateCreditFinancingSettings(new UpdateCreditFinancingSettingsCommand(2m, 29.27m, 0, "America/Bogota", preview.SettingsVersion));

        Assert.Throws<StaleCommercialDataException>(() =>
            customerCredit.CreateAuthorizedCreditSale(new CreateAuthorizedCreditSaleRequest(
                customer.CustomerId,
                [new CreditSaleItemRequest(p1.Id, 1, preview.Items[0].UnitSalePrice, preview.Items[0].ProductVersion)],
                3,
                InstallmentFrequency.Monthly,
                ExpectedMonthlyFinancingRatePercent: preview.MonthlyRatePercent,
                ExpectedCurrencyCode: preview.CurrencyCode,
                ExpectedSettingsVersion: preview.SettingsVersion)));

        // 6. Currency conversion increments Products.Version and rejects pre-conversion sale.
        var preConversionProduct = sp.GetRequiredService<IProductRepository>().GetById(p1.Id)!;
        await settings.UpdateSettingsAsync("Bodega Precios", "USD", 5);
        var postConversionProduct = sp.GetRequiredService<IProductRepository>().GetById(p1.Id)!;
        Assert.Equal(preConversionProduct.Version + 1, postConversionProduct.Version);

        Assert.Throws<StaleCommercialDataException>(() =>
            inventory.RegisterMovementWithResult(new StockMovementRequest(
                p1.Id, MovementType.Exit, 1, "Moneda previa", PaymentMethodType.Cash,
                ExpectedUnitPrice: preConversionProduct.SalePrice, ExpectedProductVersion: preConversionProduct.Version, ExpectedCurrencyCode: "COP")));
    }

    [Fact]
    public async Task WpfViewModels_PropagateOperationIdPreconditions_PreserveFormStateOnStaleConflict_AndRenderInLightAndDark()
    {
        var dbDir = Path.Combine(_tempRoot, "wpf-lote1");
        Directory.CreateDirectory(dbDir);

        using var sp = BuildProvider(dbDir);
        sp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var catalog = sp.GetRequiredService<ICatalogService>();
        var inventory = sp.GetRequiredService<IInventoryService>();
        var settings = sp.GetRequiredService<ISettingsService>();
        var dispatches = sp.GetRequiredService<IDispatchService>();
        var customerCredit = sp.GetRequiredService<ICustomerCreditService>();

        await settings.UpdateSettingsAsync("Bodega WPF", "COP", 5);
        var product = catalog.CreateProduct("Cereal 500g", "SKU-WPF-1", "Alimentos", null, 6_000m, 12_000m, 1);
        inventory.RegisterInitialStock(product.Id, 10);

        // 1. MovementFormViewModel rotates OperationId after definitive stock rejection (known rollback), detects stale price, refreshes catalog, and does NOT auto-confirm.
        var moveVm = new MovementFormViewModel(inventory, catalog, MovementType.Exit, settings);
        moveVm.SelectedProduct = moveVm.Products.First(p => p.Id == product.Id);
        moveVm.QuantityText = "50"; // Exceeds stock (definitive domain rejection with known rollback)
        var opBeforeStockError = moveVm.PendingOperationId;
        moveVm.Save();
        Assert.Contains("Stock insuficiente", moveVm.FormError, StringComparison.OrdinalIgnoreCase);
        Assert.False(moveVm.HasUncertainPendingOperation);
        Assert.NotEqual(opBeforeStockError, moveVm.PendingOperationId);

        moveVm.QuantityText = "2";
        moveVm.Notes = "Cliente mostrador";
        // Owner updates price while modal is open.
        catalog.UpdateProduct(product.Id, "Cereal 500g", "SKU-WPF-1", "Alimentos", null, 6_000m, 15_000m, 1, expectedVersion: 1);

        var closed = false;
        moveVm.RequestClose += ok => closed = ok;
        moveVm.Save();

        Assert.False(closed);
        Assert.Contains("precio", moveVm.FormError, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("2", moveVm.QuantityText);
        Assert.Equal("Cliente mostrador", moveVm.Notes);
        Assert.Equal(15_000m, moveVm.SelectedProduct!.SalePrice);
        Assert.Equal(2, moveVm.SelectedProduct.Version);
        Assert.Equal(10, inventory.GetTotalStockByProduct(product.Id));

        // Explicit second confirmation succeeds with the refreshed catalog price.
        moveVm.Save();
        Assert.True(closed);
        Assert.Equal(8, inventory.GetTotalStockByProduct(product.Id));

        // 2. DispatchTicketFormViewModel propagates stale price precondition and preserves form fields.
        var staleSummary = inventory.GetProductStockSummary().First(p => p.ProductId == product.Id);
        var dispVm = new DispatchTicketFormViewModel(dispatches, staleSummary, settings, "COP");
        dispVm.RecipientName = "Sofia Cliente";
        dispVm.DestinationAddress = "Cra 7 # 10";
        dispVm.QuantityText = "1";
        catalog.UpdateProduct(product.Id, "Cereal 500g", "SKU-WPF-1", "Alimentos", null, 6_000m, 17_000m, 1, expectedVersion: 2);

        dispVm.Save();
        Assert.Null(dispVm.CreatedOrder);
        Assert.Contains("precio", dispVm.FormError, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Sofia Cliente", dispVm.RecipientName);
        Assert.Equal("Cra 7 # 10", dispVm.DestinationAddress);

        // 3. ProductFormViewModel detects concurrent edit conflict via ExpectedVersion.
        var staleProductCopy = sp.GetRequiredService<IProductRepository>().GetById(product.Id)!;
        var prodVm = new ProductFormViewModel(catalog, inventory, staleProductCopy, currencyCode: "COP", unitOfWork: sp.GetRequiredService<IUnitOfWork>());
        catalog.UpdateProduct(product.Id, "Cereal 500g", "SKU-WPF-1", "Alimentos", null, 6_000m, 18_000m, 1, expectedVersion: staleProductCopy.Version);
        prodVm.SalePriceText = "19000";
        prodVm.Save();
        Assert.Contains("modificado", prodVm.FormError, StringComparison.OrdinalIgnoreCase);

        // 4. STA rendering smoke verification of modified modal windows in both Light and Dark themes.
        WpfTestResources.RunOnAppSta(() =>
        {
            var themeService = sp.GetRequiredService<ThemeService>();
            foreach (var isDark in new[] { false, true })
            {
                themeService.ApplyTheme(isDark);

                var mWin = new MovementFormWindow(new MovementFormViewModel(inventory, catalog, MovementType.Exit, settings));
                mWin.Measure(new System.Windows.Size(960, 700));

                var pWin = new ProductFormWindow(new ProductFormViewModel(catalog, inventory, null, currencyCode: "COP"));
                pWin.Measure(new System.Windows.Size(960, 700));

                var cWin = new CreditSaleWindow(new CreditSaleFormViewModel(customerCredit, catalog, inventory, "COP", customerCredit.GetComboProductIds(), isOwner: true));
                cWin.Measure(new System.Windows.Size(960, 700));
            }
        });
    }

    [Theory]
    [InlineData(1)]
    [InlineData(-1)]
    public async Task QuickStockActions_PreserveOperationIdOnUncertainOutcome_AndAvoidDuplicateAdjustments(int delta)
    {
        var dbDir = Path.Combine(_tempRoot, $"l1f-quick-{(delta > 0 ? "inc" : "dec")}");
        Directory.CreateDirectory(dbDir);

        using var sp = BuildProvider(dbDir);
        sp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var catalog = sp.GetRequiredService<ICatalogService>();
        var realInventory = sp.GetRequiredService<IInventoryService>();
        var settings = sp.GetRequiredService<ISettingsService>();
        var exportService = sp.GetRequiredService<IInventoryExportService>();
        var auth = sp.GetRequiredService<IAuthService>();

        await settings.UpdateSettingsAsync("Bodega Rapida", "COP", 5);
        var product = catalog.CreateProduct("Arroz 1kg", "SKU-Q-1", "Granos", null, 3_000m, 5_000m, 2);
        realInventory.RegisterInitialStock(product.Id, 10);

        var faultInventory = new FaultInjectingInventoryService(realInventory)
        {
            FailAdjustAfterCommitOnce = new TimeoutException("Respuesta perdida tras confirmar el ajuste en el anfitrion.")
        };

        var vm = new InventoryViewModel(
            catalog,
            faultInventory,
            exportService,
            new NoOpDialogService(),
            settingsService: settings,
            authService: auth);

        var row = vm.PagedItems.First(i => i.ProductId == product.Id);

        // First attempt commits in SQLite and then fails with an uncertain TimeoutException.
        if (delta > 0)
            vm.QuickIncreaseStock(row);
        else
            vm.QuickDecreaseStock(row);

        var preservedKey = vm.GetPendingQuickAdjustOperationId(product.Id, delta);
        Assert.False(string.IsNullOrWhiteSpace(preservedKey));
        Assert.True(vm.IsErrorMessage);
        Assert.Single(faultInventory.CapturedQuickAdjustOperationIds);
        Assert.Equal(preservedKey, faultInventory.CapturedQuickAdjustOperationIds[0]);

        // Reloading the view must not abandon the uncertain OperationId.
        vm.LoadData();
        Assert.Equal(preservedKey, vm.GetPendingQuickAdjustOperationId(product.Id, delta));

        // Retrying the same quick action reuses the exact key and recovers without duplicating the adjustment.
        var reloadedRow = vm.PagedItems.First(i => i.ProductId == product.Id);
        if (delta > 0)
            vm.QuickIncreaseStock(reloadedRow);
        else
            vm.QuickDecreaseStock(reloadedRow);

        Assert.False(vm.IsErrorMessage);
        Assert.Null(vm.GetPendingQuickAdjustOperationId(product.Id, delta));
        Assert.Equal(2, faultInventory.CapturedQuickAdjustOperationIds.Count);
        Assert.Equal(preservedKey, faultInventory.CapturedQuickAdjustOperationIds[1]);
        Assert.Equal(10 + delta, realInventory.GetTotalStockByProduct(product.Id));
        Assert.Equal(10 + delta, vm.PagedItems.First(i => i.ProductId == product.Id).TotalStock);
        Assert.Single(realInventory.GetProductModifications(), m => m.ProductId == product.Id && m.QuantityDelta != 0);

        // A subsequent deliberate click generates a new independent key and executes a second adjustment.
        var updatedRow = vm.PagedItems.First(i => i.ProductId == product.Id);
        if (delta > 0)
            vm.QuickIncreaseStock(updatedRow);
        else
            vm.QuickDecreaseStock(updatedRow);

        Assert.Equal(3, faultInventory.CapturedQuickAdjustOperationIds.Count);
        Assert.NotEqual(preservedKey, faultInventory.CapturedQuickAdjustOperationIds[2]);
        Assert.Equal(10 + (2 * delta), realInventory.GetTotalStockByProduct(product.Id));
        Assert.Equal(10 + (2 * delta), vm.PagedItems.First(i => i.ProductId == product.Id).TotalStock);
    }

    [Fact]
    public async Task QuickStockActions_AllowIndependentAdjustments_RejectInsufficientStock_ProtectCombos_AndKeepProductVersion()
    {
        var dbDir = Path.Combine(_tempRoot, "l1f-quick-rules");
        Directory.CreateDirectory(dbDir);

        using var sp = BuildProvider(dbDir);
        sp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var catalog = sp.GetRequiredService<ICatalogService>();
        var realInventory = sp.GetRequiredService<IInventoryService>();
        var settings = sp.GetRequiredService<ISettingsService>();
        var exportService = sp.GetRequiredService<IInventoryExportService>();
        var auth = sp.GetRequiredService<IAuthService>();
        var productsRepo = sp.GetRequiredService<IProductRepository>();

        await settings.UpdateSettingsAsync("Bodega Combos", "COP", 5);
        var simple = catalog.CreateProduct("Aceite 1L", "SKU-S-1", "Despensa", null, 8_000m, 12_000m, 1);
        realInventory.RegisterInitialStock(simple.Id, 1);

        var component = catalog.CreateProduct("Leche 1L", "SKU-COMP-1", "Lacteos", null, 2_500m, 4_000m, 1);
        realInventory.RegisterInitialStock(component.Id, 10);
        var combo = realInventory.AssembleMarketCombo(new AssembleMarketComboRequest(
            Name: "Pack 2 Leches",
            Sku: "CMB-L1F-1",
            Category: "Combos",
            SalePrice: 7_500m,
            ComboQuantity: 1,
            Components: [new MarketComboComponentRequest(component.Id, 2)],
            MinStock: 1));

        Assert.Equal(1, productsRepo.GetById(simple.Id)!.Version);
        Assert.Equal(1, productsRepo.GetById(combo.ComboProductId)!.Version);
        Assert.Equal(8, realInventory.GetTotalStockByProduct(component.Id));

        var faultInventory = new FaultInjectingInventoryService(realInventory);
        var vm = new InventoryViewModel(
            catalog,
            faultInventory,
            exportService,
            new NoOpDialogService(),
            settingsService: settings,
            authService: auth);

        // 1. Two deliberate independent adjustments on the same product both succeed with distinct keys.
        vm.QuickIncreaseStock(vm.PagedItems.First(i => i.ProductId == simple.Id));
        vm.QuickIncreaseStock(vm.PagedItems.First(i => i.ProductId == simple.Id));
        Assert.Equal(3, realInventory.GetTotalStockByProduct(simple.Id));
        Assert.Equal(2, faultInventory.CapturedQuickAdjustOperationIds.Distinct(StringComparer.Ordinal).Count());

        // 2. Drain stock to 0, then verify insufficient-stock rejection leaves no partial mutations and releases key cleanly.
        vm.QuickDecreaseStock(vm.PagedItems.First(i => i.ProductId == simple.Id));
        vm.QuickDecreaseStock(vm.PagedItems.First(i => i.ProductId == simple.Id));
        vm.QuickDecreaseStock(vm.PagedItems.First(i => i.ProductId == simple.Id));
        Assert.Equal(0, realInventory.GetTotalStockByProduct(simple.Id));

        var modsBeforeReject = realInventory.GetProductModifications().Count(m => m.ProductId == simple.Id);
        var movesBeforeReject = realInventory.GetMovements(new StockMovementFilter(ProductId: simple.Id)).Count();
        vm.QuickDecreaseStock(vm.PagedItems.First(i => i.ProductId == simple.Id));

        Assert.True(vm.IsErrorMessage);
        Assert.Contains("Stock insuficiente", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Null(vm.GetPendingQuickAdjustOperationId(simple.Id, -1));
        Assert.Equal(0, realInventory.GetTotalStockByProduct(simple.Id));
        Assert.Equal(modsBeforeReject, realInventory.GetProductModifications().Count(m => m.ProductId == simple.Id));
        Assert.Equal(movesBeforeReject, realInventory.GetMovements(new StockMovementFilter(ProductId: simple.Id)).Count());

        // 3. Combo quick increment retried after uncertain failure consumes components only once.
        faultInventory.FailAdjustAfterCommitOnce = new IOException("Fallo transitorio simulado en ajuste de combo.");
        var comboRow = vm.PagedItems.First(i => i.ProductId == combo.ComboProductId);
        vm.QuickIncreaseStock(comboRow);
        var comboPendingKey = vm.GetPendingQuickAdjustOperationId(combo.ComboProductId, 1);
        Assert.False(string.IsNullOrWhiteSpace(comboPendingKey));

        vm.QuickIncreaseStock(comboRow);
        Assert.False(vm.IsErrorMessage);
        Assert.Null(vm.GetPendingQuickAdjustOperationId(combo.ComboProductId, 1));
        Assert.Equal(2, realInventory.GetTotalStockByProduct(combo.ComboProductId));
        Assert.Equal(6, realInventory.GetTotalStockByProduct(component.Id)); // 8 - 2 = 6, NOT 4

        // 4. Ordinary quick stock adjustments must NOT bump Products.Version or trigger artificial catalog conflicts.
        Assert.Equal(1, productsRepo.GetById(simple.Id)!.Version);
        Assert.Equal(1, productsRepo.GetById(combo.ComboProductId)!.Version);
        catalog.UpdateProduct(simple.Id, "Aceite 1L", "SKU-S-1", "Despensa", null, 8_000m, 12_500m, 1, expectedVersion: 1);
        Assert.Equal(2, productsRepo.GetById(simple.Id)!.Version);
    }

    [Fact]
    public async Task WpfViewModels_OperationIdLifecycle_PreservesKeyAcrossUncertainTimeoutAndReload_AndRotatesOnConfirmationOrDefinitiveRejection()
    {
        var dbDir = Path.Combine(_tempRoot, "l1f-lifecycle");
        Directory.CreateDirectory(dbDir);

        using var sp = BuildProvider(dbDir);
        sp.GetRequiredService<IAuthService>().RegisterInitialAdministrator("owner", "Propietario", "AdminSegura1!");
        var catalog = sp.GetRequiredService<ICatalogService>();
        var realInventory = sp.GetRequiredService<IInventoryService>();
        var settings = sp.GetRequiredService<ISettingsService>();
        var realCashClosure = sp.GetRequiredService<ICashClosureService>();
        var realCustomerCredit = sp.GetRequiredService<ICustomerCreditService>();
        var auth = sp.GetRequiredService<IAuthService>();

        await settings.UpdateSettingsAsync("Bodega Ciclo", "COP", 5);
        var product = catalog.CreateProduct("Cafe 500g", "SKU-LC-1", "Bebidas", null, 10_000m, 18_000m, 1);
        realInventory.RegisterInitialStock(product.Id, 10);

        // 1. CashClosureFormViewModel: uncertain timeout preserves OperationId and period across RefreshPreview reload, then recovers without duplicating and rotates on confirmation.
        var faultClosure = new FaultInjectingCashClosureService(realCashClosure)
        {
            FailRegisterAfterCommitOnce = new TimeoutException("Timeout tras persistir el cierre de caja.")
        };
        var closureVm = new CashClosureFormViewModel(faultClosure, auth, settingsService: settings);
        closureVm.OpeningFloatText = "0";
        closureVm.CountedCashText = "0";
        var closureOpBefore = closureVm.PendingOperationId;
        var periodEndBefore = closureVm.PeriodEnd;

        closureVm.ConfirmClosure();
        Assert.True(closureVm.HasUncertainPendingOperation);
        Assert.Equal(closureOpBefore, closureVm.PendingOperationId);
        Assert.Null(closureVm.SavedClosure);

        // Reloading preview while outcome is uncertain must preserve both key and shift window.
        closureVm.RefreshPreview();
        Assert.True(closureVm.HasUncertainPendingOperation);
        Assert.Equal(closureOpBefore, closureVm.PendingOperationId);
        Assert.Equal(periodEndBefore, closureVm.PeriodEnd);

        closureVm.ConfirmClosure();
        Assert.False(closureVm.HasUncertainPendingOperation);
        Assert.NotNull(closureVm.SavedClosure);
        Assert.NotEqual(closureOpBefore, closureVm.PendingOperationId);
        Assert.Equal(2, faultClosure.CapturedOperationIds.Count);
        Assert.Equal(closureOpBefore, faultClosure.CapturedOperationIds[0]);
        Assert.Equal(closureOpBefore, faultClosure.CapturedOperationIds[1]);
        Assert.Single(realCashClosure.GetClosures());

        // 2. MovementFormViewModel: uncertain generic/IO error preserves key and payload; retry recovers without duplicating stock exit and rotates on confirmation.
        var faultInventory = new FaultInjectingInventoryService(realInventory)
        {
            FailMovementAfterCommitOnce = new IOException("Interrupcion transitoria tras guardar venta.")
        };
        var moveVm = new MovementFormViewModel(faultInventory, catalog, MovementType.Exit, settings);
        moveVm.SelectedProduct = moveVm.Products.First(p => p.Id == product.Id);
        moveVm.QuantityText = "2";
        var moveOpBefore = moveVm.PendingOperationId;

        moveVm.Save();
        Assert.True(moveVm.HasUncertainPendingOperation);
        Assert.Equal(moveOpBefore, moveVm.PendingOperationId);

        // Editing form text while uncertain must not discard the uncertain key.
        moveVm.Notes = "Nota editada tras timeout";
        Assert.Equal(moveOpBefore, moveVm.PendingOperationId);

        moveVm.Save();
        Assert.False(moveVm.HasUncertainPendingOperation);
        Assert.NotEqual(moveOpBefore, moveVm.PendingOperationId);
        Assert.Equal(8, realInventory.GetTotalStockByProduct(product.Id));
        Assert.Equal(2, faultInventory.CapturedMovementOperationIds.Count);
        Assert.Equal(moveOpBefore, faultInventory.CapturedMovementOperationIds[0]);
        Assert.Equal(moveOpBefore, faultInventory.CapturedMovementOperationIds[1]);

        // 3. CreditSaleFormViewModel: uncertain timeout preserves OperationId and original request across LookupCustomer/RefreshPreview reload even if catalog price changes afterwards.
        var customer = realCustomerCredit.RegisterOrUpdateCustomer(new RegisterCustomerRequest("Ana Ciclo", CustomerDocumentType.Cc, "1099887766", "3001112233"));
        realCustomerCredit.OwnerSetCreditLimit(new OwnerSetCreditLimitCommand(customer.CustomerId, 500_000m, "Cupo L1-F"));

        var faultCredit = new FaultInjectingCustomerCreditService(realCustomerCredit)
        {
            FailCreateSaleAfterCommitOnce = new TimeoutException("Timeout tras confirmar venta a credito.")
        };
        var creditVm = new CreditSaleFormViewModel(faultCredit, catalog, realInventory, "COP", realCustomerCredit.GetComboProductIds(), isOwner: true);
        creditVm.SelectedDocumentType = CustomerDocumentType.Cc;
        creditVm.DocumentNumberText = "1099887766";
        creditVm.LookupCustomer();
        creditVm.SelectedCatalogProduct = creditVm.AvailableCatalogProducts.First(o => o.ProductId == product.Id);
        creditVm.QuantityToAddText = "1";
        creditVm.AddItem();

        var creditOpBefore = creditVm.PendingOperationId;
        creditVm.ConfirmSale();
        Assert.True(creditVm.HasUncertainPendingOperation);
        Assert.Equal(creditOpBefore, creditVm.PendingOperationId);
        Assert.Null(creditVm.CreatedAccount);

        // Catalog price changes and user reloads customer/preview while confirmation is uncertain.
        catalog.UpdateProduct(product.Id, "Cafe 500g", "SKU-LC-1", "Bebidas", null, 10_000m, 22_000m, 1, expectedVersion: 1);
        creditVm.LookupCustomer();
        Assert.True(creditVm.HasUncertainPendingOperation);
        Assert.Equal(creditOpBefore, creditVm.PendingOperationId);

        // Retrying ConfirmSale resends the original request payload and recovers the committed sale cleanly.
        creditVm.ConfirmSale();
        Assert.False(creditVm.HasUncertainPendingOperation);
        Assert.NotNull(creditVm.CreatedAccount);
        Assert.NotEqual(creditOpBefore, creditVm.PendingOperationId);
        Assert.Equal(7, realInventory.GetTotalStockByProduct(product.Id));
        Assert.Equal(2, faultCredit.CapturedSaleOperationIds.Count);
        Assert.Equal(creditOpBefore, faultCredit.CapturedSaleOperationIds[0]);
        Assert.Equal(creditOpBefore, faultCredit.CapturedSaleOperationIds[1]);
    }

    private static ServiceProvider BuildProvider(string dataDirectory)
    {
        var services = new ServiceCollection();
        services.AddTiendaBodegasServices(dataDirectory);
        services.AddOfflineTestExchangeRates();
        return services.BuildServiceProvider();
    }

    private static void PrepareDatabaseAtVersion29(SqliteDataContext context)
    {
        using var conn = context.CreateRawOpenConnection();
        using (var createCmd = conn.CreateCommand())
        {
            createCmd.CommandText = """
                CREATE TABLE IF NOT EXISTS SchemaVersions (
                    Version INTEGER PRIMARY KEY,
                    Description TEXT NOT NULL,
                    AppliedAtUtc TEXT NOT NULL
                );
                INSERT INTO SchemaVersions (Version, Description, AppliedAtUtc)
                VALUES (30, 'placeholder', '2026-01-01T00:00:00Z');
                """;
            createCmd.ExecuteNonQuery();
        }

        SqliteSchemaMigrator.Migrate(conn);

        using (var cleanCmd = conn.CreateCommand())
        {
            cleanCmd.CommandText = "DELETE FROM SchemaVersions WHERE Version = 30;";
            cleanCmd.ExecuteNonQuery();
        }

        Assert.Equal(Enumerable.Range(1, 29).ToArray(), SqliteSchemaMigrator.GetAppliedVersions(context).ToArray());
    }

    private static void AssertIntegrityAndForeignKeys(SqliteConnection conn)
    {
        using (var check = conn.CreateCommand())
        {
            check.CommandText = "PRAGMA integrity_check;";
            Assert.Equal("ok", Convert.ToString(check.ExecuteScalar(), CultureInfo.InvariantCulture));
        }

        using (var fk = conn.CreateCommand())
        {
            fk.CommandText = "PRAGMA foreign_key_check;";
            using var reader = fk.ExecuteReader();
            Assert.False(reader.Read());
        }
    }

    private static long ReadScalarLong(SqliteConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    private static string ReadScalarString(SqliteConnection conn, string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToString(cmd.ExecuteScalar(), CultureInfo.InvariantCulture) ?? string.Empty;
    }

    private sealed class ThrowingIdempotencyRepository : IIdempotencyRepository
    {
        public IdempotencyRecord? Get(string operationType, string idempotencyKey) => null;

        public void Add(IdempotencyRecord record) =>
            throw new IOException("Fallo simulado al persistir el registro de idempotencia.");
    }

    private sealed class NoOpDialogService : IDialogService
    {
        public bool ShowProductForm(ProductFormViewModel viewModel) => false;
        public bool ShowSupplierForm(SupplierFormViewModel viewModel) => false;
        public bool ShowMovementForm(MovementFormViewModel viewModel) => false;
        public bool Confirm(string message, string title) => true;
        public string? ShowSaveFileDialog(string defaultFileName, string filter) => null;
    }

    private sealed class FaultInjectingInventoryService(IInventoryService inner) : IInventoryService
    {
        public Exception? FailAdjustAfterCommitOnce { get; set; }
        public Exception? FailMovementAfterCommitOnce { get; set; }
        public List<string?> CapturedQuickAdjustOperationIds { get; } = new();
        public List<string?> CapturedMovementOperationIds { get; } = new();

        public void RegisterMovement(StockMovementRequest request)
        {
            CapturedMovementOperationIds.Add(request.OperationId);
            inner.RegisterMovement(request);
            if (FailMovementAfterCommitOnce != null)
            {
                var ex = FailMovementAfterCommitOnce;
                FailMovementAfterCommitOnce = null;
                throw ex;
            }
        }

        public StockMovementRegistrationResultDto RegisterMovementWithResult(StockMovementRequest request) =>
            inner.RegisterMovementWithResult(request);

        public void RegisterEntry(int productId, int quantity, string notes) =>
            inner.RegisterEntry(productId, quantity, notes);

        public StockMovementRegistrationResultDto RegisterEntryWithResult(int productId, int quantity, string notes, string? operationId = null) =>
            inner.RegisterEntryWithResult(productId, quantity, notes, operationId);

        public void RegisterInitialStock(int productId, int quantity, string notes = "Stock inicial") =>
            inner.RegisterInitialStock(productId, quantity, notes);

        public StockMovementRegistrationResultDto RegisterInitialStockWithResult(int productId, int quantity, string notes = "Stock inicial", string? operationId = null) =>
            inner.RegisterInitialStockWithResult(productId, quantity, notes, operationId);

        public void RegisterExit(int productId, int quantity, string notes) =>
            inner.RegisterExit(productId, quantity, notes);

        public StockMovementRegistrationResultDto RegisterExitWithResult(int productId, int quantity, string notes, string? operationId = null) =>
            inner.RegisterExitWithResult(productId, quantity, notes, operationId);

        public IEnumerable<StockMovement> GetMovements(StockMovementFilter? filter = null) =>
            inner.GetMovements(filter);

        public IEnumerable<StockMovementDisplayDto> GetMovementDetails(StockMovementFilter? filter = null) =>
            inner.GetMovementDetails(filter);

        public int GetTotalStockByProduct(int productId) => inner.GetTotalStockByProduct(productId);
        public IEnumerable<ProductStockSummaryDto> GetProductStockSummary() => inner.GetProductStockSummary();
        public IEnumerable<CategoryValuationDto> GetCategoryValuationReport() => inner.GetCategoryValuationReport();
        public IEnumerable<LowRotationProductDto> GetLowRotationProducts(int days = 30, DateTime? referenceDate = null) => inner.GetLowRotationProducts(days, referenceDate);
        public DashboardAnalyticsDto GetDashboardAnalytics(int days = 30, DateTime? referenceDate = null) => inner.GetDashboardAnalytics(days, referenceDate);

        public ProductModificationDto AdjustStockQuick(int productId, int quantityDelta, string notes = "") =>
            AdjustStockQuick(productId, quantityDelta, notes, null);

        public ProductModificationDto AdjustStockQuick(int productId, int quantityDelta, string notes, string? operationId)
        {
            CapturedQuickAdjustOperationIds.Add(operationId);
            var result = inner.AdjustStockQuick(productId, quantityDelta, notes, operationId);
            if (FailAdjustAfterCommitOnce != null)
            {
                var ex = FailAdjustAfterCommitOnce;
                FailAdjustAfterCommitOnce = null;
                throw ex;
            }

            return result;
        }

        public IEnumerable<ProductModificationDto> GetProductModifications(ProductModificationFilter? filter = null) =>
            inner.GetProductModifications(filter);

        public AssembleMarketComboResultDto AssembleMarketCombo(AssembleMarketComboRequest request) =>
            inner.AssembleMarketCombo(request);

        public bool IsMarketCombo(int productId) => inner.IsMarketCombo(productId);
        public MarketComboDetailDto? GetMarketComboDetails(int comboProductId) => inner.GetMarketComboDetails(comboProductId);
        public UpdateMarketComboResultDto UpdateMarketCombo(UpdateMarketComboRequest request) => inner.UpdateMarketCombo(request);
    }

    private sealed class FaultInjectingCashClosureService(ICashClosureService inner) : ICashClosureService
    {
        public Exception? FailRegisterAfterCommitOnce { get; set; }
        public List<string?> CapturedOperationIds { get; } = new();

        public DateTime GetSuggestedPeriodStart(Guid? employeeGuid = null, DateTime? referenceDate = null) =>
            inner.GetSuggestedPeriodStart(employeeGuid, referenceDate);

        public CashClosureSummaryDto PreviewClosure(CashClosurePreviewRequest request) =>
            inner.PreviewClosure(request);

        public CashClosureSummaryDto RegisterClosure(RegisterCashClosureRequest request)
        {
            CapturedOperationIds.Add(request.OperationId);
            var result = inner.RegisterClosure(request);
            if (FailRegisterAfterCommitOnce != null)
            {
                var ex = FailRegisterAfterCommitOnce;
                FailRegisterAfterCommitOnce = null;
                throw ex;
            }

            return result;
        }

        public IReadOnlyList<CashClosureSummaryDto> GetClosures(Guid? employeeGuid = null, DateTime? fromDate = null, DateTime? toDate = null) =>
            inner.GetClosures(employeeGuid, fromDate, toDate);

        public CashClosureSummaryDto? GetClosureById(int id) => inner.GetClosureById(id);
    }

    private sealed class FaultInjectingCustomerCreditService(ICustomerCreditService inner) : ICustomerCreditService
    {
        public Exception? FailCreateSaleAfterCommitOnce { get; set; }
        public List<string?> CapturedSaleOperationIds { get; } = new();

        public CustomerCreditProfileDto? LookupCustomerByDocument(CustomerDocumentType documentType, string documentNumber) =>
            inner.LookupCustomerByDocument(documentType, documentNumber);

        public CustomerCreditProfileDto? LookupCustomerByCanonicalDocument(string canonicalDocument) =>
            inner.LookupCustomerByCanonicalDocument(canonicalDocument);

        public IReadOnlyList<CustomerCreditProfileDto> GetAllCustomerProfiles(string? search = null) =>
            inner.GetAllCustomerProfiles(search);

        public CustomerCreditProfileDto RegisterOrUpdateCustomer(RegisterCustomerRequest request) =>
            inner.RegisterOrUpdateCustomer(request);

        public CreditAuthorizationRequestDto SubmitAuthorizationRequest(SubmitCreditAuthorizationRequest request) =>
            inner.SubmitAuthorizationRequest(request);

        public IReadOnlyList<CreditAuthorizationRequestDto> GetAuthorizationRequests(CreditRequestStatus? status = null) =>
            inner.GetAuthorizationRequests(status);

        public CustomerCreditProfileDto ApproveRequest(ApproveCreditRequestCommand command) =>
            inner.ApproveRequest(command);

        public CreditAuthorizationRequestDto RejectRequest(RejectCreditRequestCommand command) =>
            inner.RejectRequest(command);

        public CustomerCreditProfileDto OwnerSetCreditLimit(OwnerSetCreditLimitCommand command) =>
            inner.OwnerSetCreditLimit(command);

        public CustomerCreditProfileDto SuspendCreditLine(SuspendCreditLineCommand command) =>
            inner.SuspendCreditLine(command);

        public CustomerCreditProfileDto ReactivateCreditLine(ReactivateCreditLineCommand command) =>
            inner.ReactivateCreditLine(command);

        public void UpdateCreditFinancingSettings(UpdateCreditFinancingSettingsCommand command) =>
            inner.UpdateCreditFinancingSettings(command);

        public CreditSalePreviewDto PreviewAuthorizedCreditSale(CreditSalePreviewRequest request) =>
            inner.PreviewAuthorizedCreditSale(request);

        public StoreCreditAccountDto CreateAuthorizedCreditSale(CreateAuthorizedCreditSaleRequest request)
        {
            CapturedSaleOperationIds.Add(request.OperationId);
            var result = inner.CreateAuthorizedCreditSale(request);
            if (FailCreateSaleAfterCommitOnce != null)
            {
                var ex = FailCreateSaleAfterCommitOnce;
                FailCreateSaleAfterCommitOnce = null;
                throw ex;
            }

            return result;
        }

        public AuthorizedCreditValidationResult ValidateAndReserveForExternalCredit(
            string canonicalDocument,
            decimal subtotalAmount,
            int installmentCount,
            InstallmentFrequency frequency,
            string currencyCode,
            string sourceWorkflow) =>
            inner.ValidateAndReserveForExternalCredit(canonicalDocument, subtotalAmount, installmentCount, frequency, currencyCode, sourceWorkflow);

        public void RecordUnauthorizedAttempt(string actionDescription, int? customerId = null, string notes = "") =>
            inner.RecordUnauthorizedAttempt(actionDescription, customerId, notes);

        public IReadOnlyList<CreditGovernanceAuditLogDto> GetGovernanceAuditLogs(int? customerId = null, DateTime? fromUtc = null, DateTime? toUtc = null) =>
            inner.GetGovernanceAuditLogs(customerId, fromUtc, toUtc);

        public IReadOnlySet<int> GetComboProductIds() => inner.GetComboProductIds();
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
            // Temp cleanup best effort on Windows.
        }
        catch (UnauthorizedAccessException)
        {
            // Temp cleanup best effort on Windows.
        }
    }
}
