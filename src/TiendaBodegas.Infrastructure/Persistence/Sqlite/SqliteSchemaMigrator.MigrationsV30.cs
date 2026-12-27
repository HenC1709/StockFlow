namespace TiendaBodegas.Infrastructure.Persistence.Sqlite;

public static partial class SqliteSchemaMigrator
{
    private static SchemaMigration[] GetMigrationsV30() =>
    [
        new SchemaMigration(
            Version: 30,
            Description: "Add IdempotencyRecords table and selective optimistic concurrency Version columns on Products and Settings",
            Sql: """
                CREATE TABLE IF NOT EXISTS IdempotencyRecords (
                    OperationType TEXT NOT NULL
                        CHECK (length(trim(OperationType)) > 0),
                    IdempotencyKey TEXT NOT NULL
                        CHECK (length(trim(IdempotencyKey)) BETWEEN 1 AND 128),
                    ActorGuid TEXT NOT NULL
                        CHECK (length(trim(ActorGuid)) > 0),
                    RequestHash TEXT NOT NULL
                        CHECK (length(RequestHash) = 64),
                    ResultEntityType TEXT NOT NULL DEFAULT '',
                    ResultEntityId INTEGER NULL,
                    ResultPayloadJson TEXT NOT NULL,
                    CreatedAtUtc TEXT NOT NULL,
                    PRIMARY KEY (OperationType, IdempotencyKey)
                );

                CREATE INDEX IF NOT EXISTS IX_IdempotencyRecords_CreatedAtUtc
                    ON IdempotencyRecords (CreatedAtUtc);

                ALTER TABLE Products
                    ADD COLUMN Version INTEGER NOT NULL DEFAULT 1
                    CHECK (Version >= 1);

                ALTER TABLE Settings
                    ADD COLUMN Version INTEGER NOT NULL DEFAULT 1
                    CHECK (Version >= 1);
                """)
    ];
}
