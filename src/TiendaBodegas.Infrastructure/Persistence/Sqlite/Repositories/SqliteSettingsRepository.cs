using System.Globalization;
using Microsoft.Data.Sqlite;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Enums;
using TiendaBodegas.Domain.Exceptions;
using TiendaBodegas.Domain.Interfaces;

namespace TiendaBodegas.Infrastructure.Persistence.Sqlite.Repositories;

/// <summary>
/// SQLite-backed repository implementation for singleton <see cref="AppSettings"/> preferences.
/// </summary>
public class SqliteSettingsRepository : ISettingsRepository
{
    private readonly SqliteDataContext _context;

    public SqliteSettingsRepository(SqliteDataContext context)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
    }

    public AppSettings Get()
    {
        using var lease = _context.AcquireConnection();
        using var command = lease.CreateCommand();
        command.CommandText = """
            SELECT BusinessName, CurrencyCode, DefaultLowStockThreshold, ThemeMode,
                   ShippingBaseFee, ShippingRatePerKm, ShippingRatePerMinute,
                   EnabledPaymentMethods, AddiCommissionPercent, SistecreditoCommissionPercent, CreditFeeMode,
                   StoreCreditMonthlyFinancingRatePercent, StoreCreditMaxLegalAnnualRatePercent,
                   StoreCreditDelinquencyGraceDays, BusinessTimeZoneId, Version
            FROM Settings
            WHERE Id = 1;
            """;

        using var reader = command.ExecuteReader();
        if (!reader.Read())
            return new AppSettings();

        var settings = new AppSettings(
            reader.GetString(0),
            reader.GetString(1),
            reader.GetInt32(2),
            reader.GetString(3),
            decimal.Parse(reader.GetString(4), CultureInfo.InvariantCulture),
            decimal.Parse(reader.GetString(5), CultureInfo.InvariantCulture),
            decimal.Parse(reader.GetString(6), CultureInfo.InvariantCulture),
            reader.GetString(7),
            decimal.Parse(reader.GetString(8), CultureInfo.InvariantCulture),
            decimal.Parse(reader.GetString(9), CultureInfo.InvariantCulture),
            (CreditFeeMode)reader.GetInt32(10),
            reader.FieldCount > 11 && !reader.IsDBNull(11) ? decimal.Parse(reader.GetString(11), CultureInfo.InvariantCulture) : 0m,
            reader.FieldCount > 12 && !reader.IsDBNull(12) ? decimal.Parse(reader.GetString(12), CultureInfo.InvariantCulture) : AppSettings.DefaultMaxLegalAnnualRatePercent,
            reader.FieldCount > 13 && !reader.IsDBNull(13) ? reader.GetInt32(13) : 0,
            reader.FieldCount > 14 && !reader.IsDBNull(14) ? reader.GetString(14) : AppSettings.DefaultBusinessTimeZoneId);

        var version = reader.FieldCount > 15 && !reader.IsDBNull(15) ? reader.GetInt32(15) : 1;
        settings.SetPersistedVersion(version);
        return settings;
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        using var lease = _context.AcquireConnection();
        var currentVersion = ReadCurrentVersion(lease);

        if (!currentVersion.HasValue)
        {
            using var insertCommand = lease.CreateCommand();
            insertCommand.CommandText = """
                INSERT INTO Settings (
                    Id, BusinessName, CurrencyCode, DefaultLowStockThreshold, ThemeMode,
                    ShippingBaseFee, ShippingRatePerKm, ShippingRatePerMinute,
                    EnabledPaymentMethods, AddiCommissionPercent, SistecreditoCommissionPercent, CreditFeeMode,
                    StoreCreditMonthlyFinancingRatePercent, StoreCreditMaxLegalAnnualRatePercent,
                    StoreCreditDelinquencyGraceDays, BusinessTimeZoneId, Version
                )
                VALUES (
                    1, @BusinessName, @CurrencyCode, @DefaultLowStockThreshold, @ThemeMode,
                    @ShippingBaseFee, @ShippingRatePerKm, @ShippingRatePerMinute,
                    @EnabledPaymentMethods, @AddiCommissionPercent, @SistecreditoCommissionPercent, @CreditFeeMode,
                    @StoreCreditMonthlyFinancingRatePercent, @StoreCreditMaxLegalAnnualRatePercent,
                    @StoreCreditDelinquencyGraceDays, @BusinessTimeZoneId, 1
                );
                """;
            BindSettingsParameters(insertCommand, settings);
            insertCommand.ExecuteNonQuery();
            settings.AdvancePersistedVersion(1);
            return;
        }

        using var updateCommand = lease.CreateCommand();
        updateCommand.CommandText = """
            UPDATE Settings
            SET BusinessName = @BusinessName,
                CurrencyCode = @CurrencyCode,
                DefaultLowStockThreshold = @DefaultLowStockThreshold,
                ThemeMode = @ThemeMode,
                ShippingBaseFee = @ShippingBaseFee,
                ShippingRatePerKm = @ShippingRatePerKm,
                ShippingRatePerMinute = @ShippingRatePerMinute,
                EnabledPaymentMethods = @EnabledPaymentMethods,
                AddiCommissionPercent = @AddiCommissionPercent,
                SistecreditoCommissionPercent = @SistecreditoCommissionPercent,
                CreditFeeMode = @CreditFeeMode,
                StoreCreditMonthlyFinancingRatePercent = @StoreCreditMonthlyFinancingRatePercent,
                StoreCreditMaxLegalAnnualRatePercent = @StoreCreditMaxLegalAnnualRatePercent,
                StoreCreditDelinquencyGraceDays = @StoreCreditDelinquencyGraceDays,
                BusinessTimeZoneId = @BusinessTimeZoneId,
                Version = Version + 1
            WHERE Id = 1
              AND Version = @ExpectedVersion;
            """;
        BindSettingsParameters(updateCommand, settings);
        updateCommand.Parameters.AddWithValue("@ExpectedVersion", settings.ExpectedVersion);

        var rowsAffected = updateCommand.ExecuteNonQuery();
        if (rowsAffected == 0)
        {
            var latestVersion = ReadCurrentVersion(lease);
            throw new ConcurrencyConflictException(
                "La configuración comercial fue modificada por otra operación simultánea. Recargue los ajustes e intente nuevamente.",
                entityType: "Settings",
                entityId: "1",
                expectedVersion: settings.ExpectedVersion,
                currentVersion: latestVersion);
        }

        settings.AdvancePersistedVersion(settings.ExpectedVersion + 1);
    }

    public void SaveThemeMode(string themeMode)
    {
        var normalizedTheme = ThemeModes.Normalize(themeMode);

        using var lease = _context.AcquireConnection();
        using var updateCommand = lease.CreateCommand();
        updateCommand.CommandText = """
            UPDATE Settings
            SET ThemeMode = @ThemeMode
            WHERE Id = 1;
            """;
        updateCommand.Parameters.AddWithValue("@ThemeMode", normalizedTheme);

        if (updateCommand.ExecuteNonQuery() > 0)
            return;

        // First-run fallback when the singleton Settings row has not been inserted yet.
        var initial = new AppSettings();
        initial.UpdateThemeOnly(normalizedTheme);
        Save(initial);
    }

    private static int? ReadCurrentVersion(SqliteConnectionLease lease)
    {
        using var command = lease.CreateCommand();
        command.CommandText = "SELECT Version FROM Settings WHERE Id = 1;";
        var scalar = command.ExecuteScalar();
        return scalar == null || scalar == DBNull.Value
            ? null
            : Convert.ToInt32(scalar, CultureInfo.InvariantCulture);
    }

    private static void BindSettingsParameters(SqliteCommand command, AppSettings settings)
    {
        command.Parameters.AddWithValue("@BusinessName", settings.BusinessName);
        command.Parameters.AddWithValue("@CurrencyCode", settings.CurrencyCode);
        command.Parameters.AddWithValue("@DefaultLowStockThreshold", settings.DefaultLowStockThreshold);
        command.Parameters.AddWithValue("@ThemeMode", settings.ThemeMode);
        command.Parameters.AddWithValue("@ShippingBaseFee", settings.ShippingBaseFee.ToString(CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@ShippingRatePerKm", settings.ShippingRatePerKm.ToString(CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@ShippingRatePerMinute", settings.ShippingRatePerMinute.ToString(CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@EnabledPaymentMethods", settings.EnabledPaymentMethods);
        command.Parameters.AddWithValue("@AddiCommissionPercent", settings.AddiCommissionPercent.ToString(CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@SistecreditoCommissionPercent", settings.SistecreditoCommissionPercent.ToString(CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@CreditFeeMode", (int)settings.CreditFeeMode);
        command.Parameters.AddWithValue("@StoreCreditMonthlyFinancingRatePercent", settings.StoreCreditMonthlyFinancingRatePercent.ToString(CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@StoreCreditMaxLegalAnnualRatePercent", settings.StoreCreditMaxLegalAnnualRatePercent.ToString(CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("@StoreCreditDelinquencyGraceDays", settings.StoreCreditDelinquencyGraceDays);
        command.Parameters.AddWithValue("@BusinessTimeZoneId", settings.BusinessTimeZoneId);
    }
}

