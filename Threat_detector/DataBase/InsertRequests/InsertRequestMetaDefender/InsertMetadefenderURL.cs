using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.Text.Json;
using System.Threading.Tasks;
using Threat_detector.DataBase.CreateTables.FabricCommand;
using Threat_detector.DataBase.DbPathClass;
using Threat_detector.DataBase.PoolConnection;
using Threat_detector.DatamModel.ParsedData;

namespace Threat_detector.DataBase.InsertRequests.InsertRequestMetaDefender
{
    public class InsertMetadefenderURL
    {
        private readonly ILogger<InsertMetadefenderURL> _logger;
        private readonly DBPath _dbPath;
        private readonly PoolSQLite _poolSqlite;
        private readonly FactoryClassCommands _factoryClassCommands;
        private const string _commandSQLite = "insertmetadefenderurl";

        public InsertMetadefenderURL(ILogger<InsertMetadefenderURL> logger, DBPath dBPath, PoolSQLite poolSQLite, FactoryClassCommands factoryClassCommands)
        {
            _logger = logger;
            _dbPath = dBPath;
            _poolSqlite = poolSQLite;
            _factoryClassCommands = factoryClassCommands;
        }

        public async Task<long?> InsertMethod(ParsedMetaDefenderUrlData parsedMetaDefenderUrlData, CancellationToken cancellation)
        {
            SQLiteConnection connection = null;
            SQLiteTransaction sQLiteTransaction = null;
            try
            {
                if (parsedMetaDefenderUrlData == null)
                    return 0;

                connection = await _poolSqlite.ConnectionOpen().ConfigureAwait(false);
                sQLiteTransaction = connection.BeginTransaction();

                string command = _factoryClassCommands.FabricMethod(_commandSQLite).ToString();

                await using (SQLiteCommand commandsql = new SQLiteCommand(command, connection, sQLiteTransaction))
                {
                    commandsql.Parameters.AddWithValue("@Address", parsedMetaDefenderUrlData.Address);
                    commandsql.Parameters.AddWithValue("@LookupStartTime", parsedMetaDefenderUrlData.LookupStartTime);
                    commandsql.Parameters.AddWithValue("@DetectedBy", parsedMetaDefenderUrlData.DetectedBy);
                    commandsql.Parameters.AddWithValue("@SourcesCount", parsedMetaDefenderUrlData.SourcesCount);
                    commandsql.Parameters.AddWithValue("@SourcesSummary", JsonSerializer.Serialize(parsedMetaDefenderUrlData.SourcesSummary));
                    commandsql.Parameters.AddWithValue("@WhoisDomainName", parsedMetaDefenderUrlData.WhoisDomainName);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrarName", parsedMetaDefenderUrlData.WhoisRegistrarName);
                    commandsql.Parameters.AddWithValue("@WhoisCreateDate", parsedMetaDefenderUrlData.WhoisCreateDate);
                    commandsql.Parameters.AddWithValue("@WhoisExpireDate", parsedMetaDefenderUrlData.WhoisExpireDate);
                    commandsql.Parameters.AddWithValue("@WhoisNameServers", parsedMetaDefenderUrlData.WhoisNameServers);
                    commandsql.Parameters.AddWithValue("@WhoisAuditUpdateDate", parsedMetaDefenderUrlData.WhoisAuditUpdateDate);
                    commandsql.Parameters.AddWithValue("@WhoisContactEmail", parsedMetaDefenderUrlData.WhoisContactEmail);
                    commandsql.Parameters.AddWithValue("@WhoisRegCreateDate", parsedMetaDefenderUrlData.WhoisRegCreateDate);
                    commandsql.Parameters.AddWithValue("@WhoisRegExpireDate", parsedMetaDefenderUrlData.WhoisRegExpireDate);
                    commandsql.Parameters.AddWithValue("@WhoisRegUpdateDate", parsedMetaDefenderUrlData.WhoisRegUpdateDate);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantOrganization", parsedMetaDefenderUrlData.WhoisRegistrantOrganization);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantName", parsedMetaDefenderUrlData.WhoisRegistrantName);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantStreet", parsedMetaDefenderUrlData.WhoisRegistrantStreet);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantCity", parsedMetaDefenderUrlData.WhoisRegistrantCity);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantState", parsedMetaDefenderUrlData.WhoisRegistrantState);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantPostalCode", parsedMetaDefenderUrlData.WhoisRegistrantPostalCode);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantCountry", parsedMetaDefenderUrlData.WhoisRegistrantCountry);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantEmail", parsedMetaDefenderUrlData.WhoisRegistrantEmail);
                    commandsql.Parameters.AddWithValue("@WhoisRegistrantPhone", parsedMetaDefenderUrlData.WhoisRegistrantPhone);

                    long? result = (long?)await commandsql.ExecuteScalarAsync().ConfigureAwait(false);
                    long? exec = result > 0 ? result : 0;

                    await sQLiteTransaction.CommitAsync().ConfigureAwait(false);
                    if (exec == 0)
                        return 0;
                    return exec;
                }
            }
            catch (SQLiteException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            catch (InvalidOperationException EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            catch (Exception EX)
            {
                _logger.LogError($"❌ Исключение: {EX.Message}\n📚 StackTrace: {EX.StackTrace}\n📎 Внутреннее исключение: {EX.InnerException?.Message ?? "Нет"}");
                if (sQLiteTransaction != null && sQLiteTransaction.Connection != null &&
                    sQLiteTransaction.Connection.State == System.Data.ConnectionState.Open)
                {
                    await sQLiteTransaction.RollbackAsync().ConfigureAwait(false);
                    return 0;
                }
                else
                {
                    return 0;
                }
            }
            finally
            {
                try
                { if (connection != null) _poolSqlite?.ConnectionClose(connection); if (sQLiteTransaction != null) sQLiteTransaction.Dispose(); }
                catch { }
            }
        }
    }
}
