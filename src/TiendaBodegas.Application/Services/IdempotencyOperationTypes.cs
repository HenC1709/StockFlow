namespace TiendaBodegas.Application.Services;

/// <summary>
/// Internal application-controlled operation types used as the scope prefix for idempotency keys.
/// </summary>
public static class IdempotencyOperationTypes
{
    public const string InventorySaleExit = "inventory.sale_exit";
    public const string InventoryEntry = "inventory.entry";
    public const string InventoryInitialStock = "inventory.initial_stock";
    public const string InventoryExit = "inventory.exit";
    public const string InventoryQuickAdjust = "inventory.quick_adjust";
    public const string InventoryComboAssemble = "inventory.combo_assemble";
    public const string InventoryComboUpdate = "inventory.combo_update";

    public const string CatalogProductCreate = "catalog.product_create";
    public const string CatalogSupplierCreate = "catalog.supplier_create";

    public const string CreditAuthorizedSale = "credit.authorized_sale";
    public const string CreditManualCreate = "credit.manual_create";
    public const string CreditPayment = "credit.payment";
    public const string CreditPaymentReversal = "credit.payment_reversal";
    public const string CreditBalanceRefund = "credit.balance_refund";
    public const string CreditBalanceApply = "credit.balance_apply";
    public const string CreditCancel = "credit.cancel";

    public const string CreditRequestSubmit = "credit.request_submit";
    public const string CreditRequestApprove = "credit.request_approve";
    public const string CreditRequestReject = "credit.request_reject";
    public const string CreditLimitSet = "credit.limit_set";
    public const string CreditLineSuspend = "credit.line_suspend";
    public const string CreditLineReactivate = "credit.line_reactivate";

    public const string DispatchCreate = "dispatch.create";
    public const string DispatchApprove = "dispatch.approve";
    public const string DispatchMarkDispatched = "dispatch.mark_dispatched";
    public const string DispatchCollect = "dispatch.collect";
    public const string DispatchRefund = "dispatch.refund";
    public const string DispatchStop = "dispatch.stop";
    public const string DispatchReturn = "dispatch.return";

    public const string CashClosureRegister = "cash.closure_register";
}
