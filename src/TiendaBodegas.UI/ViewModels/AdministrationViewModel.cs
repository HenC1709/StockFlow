using System.Collections.Specialized;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Application.Services;

namespace TiendaBodegas.UI.ViewModels;

/// <summary>
/// Subsections exposed inside the administrator-only Administration workspace.
/// </summary>
public enum AdministrationSection
{
    Employees,
    Security
}

/// <summary>
/// ViewModel for the independent Administration section, organizing existing employee management
/// and master recovery key controls without altering authorization rules or business logic.
/// </summary>
public partial class AdministrationViewModel : ObservableObject
{
    private readonly IAuthService? _authService;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEmployeesActive))]
    [NotifyPropertyChangedFor(nameof(IsSecurityActive))]
    private AdministrationSection _activeSection = AdministrationSection.Employees;

    /// <summary>Gets the reused administrator-only user and recovery key ViewModel.</summary>
    public UserManagementViewModel Users { get; }

    /// <summary>Gets the section page title.</summary>
    public string Title => "Administración";

    /// <summary>Gets the concise subtitle describing the Administration workspace.</summary>
    public string Subtitle => "Gestión de cuentas de empleados y clave maestra de recuperación";

    /// <summary>Gets whether the Employees subsection is currently selected.</summary>
    public bool IsEmployeesActive => ActiveSection == AdministrationSection.Employees;

    /// <summary>Gets whether the Security subsection is currently selected.</summary>
    public bool IsSecurityActive => ActiveSection == AdministrationSection.Security;

    /// <summary>Gets whether the active session is authorized to access Administration.</summary>
    public bool CanAccess => RolePermissions.IsAuthorized(_authService, RolePermissions.CanManageSettings);

    /// <summary>Gets whether the employee list currently has no accounts to display.</summary>
    public bool HasNoUsers => Users.Users.Count == 0;

    /// <summary>Gets a live summary caption of registered and active accounts.</summary>
    public string AccountsSummaryText
    {
        get
        {
            var total = Users.Users.Count;
            if (total == 0)
                return "Sin cuentas cargadas";

            var active = Users.Users.Count(u => u.IsActive);
            return $"{total} {(total == 1 ? "cuenta" : "cuentas")} · {active} {(active == 1 ? "activa" : "activas")}";
        }
    }

    public AdministrationViewModel(
        UserManagementViewModel userManagement,
        IAuthService? authService = null)
    {
        Users = userManagement ?? throw new ArgumentNullException(nameof(userManagement));
        _authService = authService;
        Users.Users.CollectionChanged += OnUsersCollectionChanged;
    }

    /// <summary>Switches to the Employees subsection.</summary>
    [RelayCommand]
    public void ShowEmployees()
    {
        if (!CanAccess)
            return;

        ActiveSection = AdministrationSection.Employees;
    }

    /// <summary>Switches to the Security (master recovery key) subsection.</summary>
    [RelayCommand]
    public void ShowSecurity()
    {
        if (!CanAccess)
            return;

        ActiveSection = AdministrationSection.Security;
    }

    /// <summary>Reloads employee and recovery key state when authorized; clears sensitive state otherwise.</summary>
    public void LoadData()
    {
        if (!CanAccess)
        {
            ResetSessionState();
            return;
        }

        Users.LoadData();
        NotifyAccountSummaryChanged();
    }

    /// <summary>Clears plaintext password buffers, one-time recovery keys, and resets active subsection on logout/switch.</summary>
    public void ResetSessionState()
    {
        Users.ResetSessionState();
        ActiveSection = AdministrationSection.Employees;
        NotifyAccountSummaryChanged();
    }

    private void OnUsersCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e) =>
        NotifyAccountSummaryChanged();

    private void NotifyAccountSummaryChanged()
    {
        OnPropertyChanged(nameof(HasNoUsers));
        OnPropertyChanged(nameof(AccountsSummaryText));
    }
}
